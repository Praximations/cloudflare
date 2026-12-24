package control

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/store"
)

// Platform secret rotation, make-before-break.
//
// A rotation runs through two phases, each published as a revision that
// must settle (reach every live edge) before the next step:
//
//	accept  edges sign with the current secret's zone keys and also accept
//	        the next secret's (Policy.Bot.Version extension,
//	        edgeconfig.BotConfig.ChallengeAccept)
//	sign    the next secret becomes the signing secret; edges still accept
//	        the previous one's keys
//	retire  once phase sign's revision settled and the retire grace passed
//	        (clearance TTL + challenge TTL + clock allowance), the previous
//	        secret is dropped
//
// A revision is in place when it is published, the rollout's stable
// revision is at least it (when the Hub serves rollout targets) and every
// live edge runs it or a later one of the store's epoch. It has settled
// once it stayed in place for the settle hold: an edge's watchdog can
// revert a revision it applied (and a restart loads the edge's last good
// config) while its window is open, which is after the rollout counted the
// revision as stable.
//
// An edge can fall back even later: a longer watchdog window, a restart
// from an older last good config, an edge that comes back after it was
// away. In phase sign such an edge signs with the previous key again, and
// its clearances must stay accepted for their whole life. So a settled
// phase sign is watched until the previous key retires: when a live edge
// runs a revision older than phase sign's, or did since the phase settled
// (the Hub remembers it, so an edge that catches up at once is not missed),
// the phase is no longer settled (settled_at and retire_at are cleared in
// the store, so a restart does not forget it), nothing retires while it
// does, and the whole grace counts again from when the phase settles again.
// An edge that is not live is not waited for, as everywhere; when it comes
// back it has signed with the previous key all the while.
//
// The loop (runSecrets) keeps no state that matters across restarts: every
// step reads the store, and each phase change is a compare-and-swap on the
// rotation's id, phase and revision. Only the settle hold is counted in
// memory: a restart counts it anew.

// Errors of the rotation operations. They may be wrapped; test with
// errors.Is.
var (
	// ErrRotationInProgress: a rotation runs; another starts once it
	// completes (HTTP 409 rotation_in_progress).
	ErrRotationInProgress = errors.New("control: a platform secret rotation is in progress")
	// ErrRotationUnreadable: the stored rotation was written by another
	// build and cannot be used (HTTP 409 rotation_unreadable).
	ErrRotationUnreadable = errors.New("control: the stored platform secret rotation cannot be used by this build")
	// ErrNoRotation: no rotation runs (HTTP 409 no_rotation).
	ErrNoRotation = errors.New("control: no platform secret rotation is in progress")
	// ErrRotationNotAbortable: the rotation is past phase accept (HTTP 409
	// rotation_not_abortable).
	ErrRotationNotAbortable = errors.New("control: the platform secret rotation can no longer be aborted")
)

// Defaults of the rotation options.
const (
	defaultSecretRotationTick       = 5 * time.Second
	defaultSecretRotationStallAfter = time.Hour
	// defaultSecretRotationSettleHold covers the edges' watchdog window
	// (60s by default) counted from when the last edge reported the
	// revision, and the report of a revert.
	defaultSecretRotationSettleHold = 90 * time.Second
	// defaultSecretRotationRetireGrace keeps the previous secret's keys
	// accepted after phase sign settled for the life of every clearance
	// and challenge issued with them, plus a clock allowance.
	defaultSecretRotationRetireGrace = edgeconfig.ChallengeClearanceTTL + edgeconfig.ChallengeSolveTTL + 2*time.Minute
	// secretErrorLogEvery bounds how often a failing phase change is logged.
	secretErrorLogEvery = time.Minute
	// secretWakeGap is the least time between two checks of the rotation
	// loop that the edges' reports wake (or SecretRotationTick, if
	// shorter).
	secretWakeGap = 250 * time.Millisecond
	// maxWaitingEdges bounds the edges WaitingFor names.
	maxWaitingEdges = 5
)

// secretState is the rotation loop's in-memory state: options, the
// process start (edges must have had one live window to report), the settle
// hold and log de-duplication. Nothing in it is needed to resume after a
// restart.
type secretState struct {
	tick, stallAfter, retireGrace time.Duration
	settleHold                    time.Duration
	acmeTick                      time.Duration // pending ACME key resolution (secret_acme.go)

	// firstInput is the first revision this process read to compile
	// (0: none yet). Revisions at or after it were compiled by this
	// build, so they carry the rotation's keys.
	firstInput atomic.Uint64

	mu         sync.Mutex
	started    time.Time // when Run started (zero: not running)
	placeKey   string    // rotation id/phase/revision inPlace is about
	inPlace    time.Time // since when that revision is in place on every live edge (zero: it is not)
	stallKey   string    // rotation id/phase whose stall was logged
	failKey    string    // rotation id/phase whose phase change keeps failing
	failSince  time.Time
	failErr    string
	failLogged time.Time
}

func newSecretState(o Options) *secretState {
	st := &secretState{
		tick:        o.SecretRotationTick,
		stallAfter:  o.SecretRotationStallAfter,
		retireGrace: o.SecretRotationRetireGrace,
		settleHold:  o.SecretRotationSettleHold,
		acmeTick:    defaultACMEResolveTick,
	}
	if st.tick <= 0 {
		st.tick = defaultSecretRotationTick
	}
	if st.stallAfter <= 0 {
		st.stallAfter = defaultSecretRotationStallAfter
	}
	if st.retireGrace <= 0 {
		st.retireGrace = defaultSecretRotationRetireGrace
	}
	switch {
	case st.settleHold == 0:
		st.settleHold = defaultSecretRotationSettleHold
	case st.settleHold < 0:
		st.settleHold = 0
	}
	return st
}

// noteInput records the first revision this process read to compile.
func (st *secretState) noteInput(rev uint64) {
	if rev > 0 {
		st.firstInput.CompareAndSwap(0, rev)
	}
}

// SecretRotationStatus is a rotation in progress, as the API shows it. It
// holds no secret, key or digest of either.
type SecretRotationStatus struct {
	ID         string    `json:"id"`
	Phase      string    `json:"phase"` // "accept" | "sign"
	StartedAt  time.Time `json:"started_at"`
	PhaseSince time.Time `json:"phase_since"`
	// PhaseRev is the revision that began the phase.
	PhaseRev uint64 `json:"phase_rev"`
	// NextPhase is "sign" in phase accept, "retire" in phase sign.
	NextPhase string `json:"next_phase"`
	// NextPhaseDue is when the next phase is due, once known: the retire
	// time after phase sign settled. Phase accept waits for rollouts, so
	// its end is never known in advance.
	NextPhaseDue *time.Time `json:"next_phase_due,omitempty"`
	// SettledAt is since when phase sign has been in place on every live
	// edge, once it settled; the retire grace counts from it.
	SettledAt *time.Time `json:"settled_at,omitempty"`
	// FellBackAt is when an edge first ran a config older than phase
	// sign's again after the phase had settled. The retire grace starts
	// over each time that happens.
	FellBackAt *time.Time `json:"fell_back_at,omitempty"`
	// WaitingFor says what the phase waits for; "" when nothing.
	WaitingFor string `json:"waiting_for,omitempty"`
	// Stalled: the phase has waited longer than StallAfter, counted from
	// its start, from FellBackAt, or from the retire time that passed
	// (alarm platform_secret_rotation_stalled).
	Stalled      bool       `json:"stalled"`
	StalledSince *time.Time `json:"stalled_since,omitempty"`
}

// PlatformSecretStatus is GET /api/v1/platform_secret/rotation.
type PlatformSecretStatus struct {
	// Rotation is the rotation in progress, or nil.
	Rotation *SecretRotationStatus `json:"rotation"`
	// LastRotation is the most recent finished one, or nil.
	LastRotation *RotationRecord `json:"last_rotation"`
	// LastCompletedRotation is the most recent completed one when
	// LastRotation was aborted; nil otherwise.
	LastCompletedRotation *RotationRecord `json:"last_completed_rotation,omitempty"`
	// PreviousKeyAcceptedBy names the live edges that still accept the key
	// the most recent completed rotation retired, because they do not run
	// its revision or a later one yet; "" when none does (alarm
	// platform_secret_previous_key_accepted after StallAfter).
	PreviousKeyAcceptedBy string `json:"previous_key_accepted_by,omitempty"`
	// SecretSince is when the current signing secret became current
	// (its creation, or the phase change that made it current); nil before
	// the secret exists.
	SecretSince *time.Time `json:"secret_since"`
	// Unreadable says why the stored rotation cannot be used by this build
	// (alarm platform_secret_rotation_unreadable); "" when it can.
	Unreadable  string        `json:"unreadable,omitempty"`
	RetireGrace time.Duration `json:"-"`
	StallAfter  time.Duration `json:"-"`
}

// lastCompleted returns the most recent completed rotation, or nil.
func (st *PlatformSecretStatus) lastCompleted() *RotationRecord {
	return (&platformSecretData{LastRotation: st.LastRotation, LastCompleted: st.LastCompletedRotation}).lastCompleted()
}

// previousKeyOverdue reports whether edges still accept a key that retired
// more than StallAfter before now.
func (st *PlatformSecretStatus) previousKeyOverdue(now time.Time) bool {
	return st.PreviousKeyAcceptedBy != "" && now.Sub(st.lastCompleted().CompletedAt) > st.StallAfter
}

// runSecrets advances platform secret rotations until ctx ends: every
// SecretRotationTick, and while a settled phase sign waits to retire the
// previous key also when the Hub sees a change (an edge's report or poll),
// at most once per secretWakeGap.
func (s *Service) runSecrets(ctx context.Context) {
	t := time.NewTicker(s.secrets.tick)
	defer t.Stop()
	gap := time.NewTimer(0)
	defer gap.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-gap.C:
		}
		next := s.hub.Changed() // taken before the edges are read: no report is missed
		var changed <-chan struct{}
		if s.secretsTick(ctx) {
			changed = next
		}
		gap.Reset(min(secretWakeGap, s.secrets.tick))
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-changed:
		}
	}
}

// markSecretsStarted records the start of Run (secretSettled waits one
// live window from it).
func (s *Service) markSecretsStarted() {
	s.secrets.mu.Lock()
	s.secrets.started = s.now()
	s.secrets.mu.Unlock()
}

// readSecretDocView reads the platform secret item in a View; nil without
// one.
func (s *Service) readSecretDocView(ctx context.Context) (*secretDoc, error) {
	var d *secretDoc
	err := s.store.View(ctx, func(tx store.Tx) error {
		var err error
		d, err = readSecretDoc(tx)
		return err
	})
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	return d, err
}

// secretsTick takes the next step of a rotation, if one is due. watch
// reports that phase sign has settled and the previous key waits to retire:
// the edges' reports then matter as they come.
func (s *Service) secretsTick(ctx context.Context) (watch bool) {
	d, err := s.readSecretDocView(ctx)
	if err != nil || d == nil {
		return false // the publisher reports an unreadable secret
	}
	r := d.rotation()
	if r == nil {
		s.clearSecretLogState()
		return false
	}
	now := s.now()
	if first := s.secrets.firstInput.Load(); first != 0 && r.PhaseRev <= first && r.SettledAt.IsZero() {
		// The phase began before this process compiled anything: edges may
		// run that revision as another build compiled it (a build without
		// rotation support leaves the accept-only keys out, and edges never
		// fetch the same revision again). Begin the phase anew at a
		// revision this process compiles.
		s.secretTransition(ctx, r, "restamp", slog.LevelInfo, func(d *secretDoc, data *platformSecretData, rev uint64) {
			nr := *d.data.Rotation
			nr.PhaseRev = rev
			data.Rotation = &nr
		}, "platform secret rotation: the phase began before this control plane started; it waits for a revision this control plane compiled")
		return false
	}
	switch {
	case r.Phase == rotationPhaseAccept:
		if _, ok, _ := s.secretSettled(r); ok {
			s.secretTransition(ctx, r, "accept to sign", slog.LevelInfo, func(d *secretDoc, data *platformSecretData, rev uint64) {
				data.PreviousSecret, data.Secret, data.NextSecret = data.Secret, data.NextSecret, ""
				data.SecretSince = now
				nr := *d.data.Rotation
				nr.Phase, nr.PhaseSince, nr.PhaseRev = rotationPhaseSign, now, rev
				data.Rotation = &nr
			}, "platform secret rotation: every live edge accepts the new key; edges now sign with it")
			return false
		}
	case r.SettledAt.IsZero():
		if since, ok, _ := s.secretSettled(r); ok {
			s.secretTransition(ctx, r, "settle", slog.LevelInfo, func(d *secretDoc, data *platformSecretData, rev uint64) {
				nr := *d.data.Rotation
				nr.SettledAt, nr.RetireAt = since, since.Add(s.secrets.retireGrace)
				data.Rotation = &nr
			}, "platform secret rotation: every live edge signs with the new key; the previous key retires at")
			return true
		}
	default:
		_, older := s.edgesBefore(r.PhaseRev)
		edge, until := s.lastEdgeBefore(r.PhaseRev)
		if older.n == 0 && until.After(r.SettledAt) {
			older.add(edge, "ran an older config until "+until.UTC().Format(time.RFC3339))
		}
		if older.n > 0 {
			// The edge signs with the previous key again, or did until it
			// caught up: what it signed must be accepted for its whole
			// life, so the grace starts over once the phase settles again.
			s.secretTransition(ctx, r, "fall back", slog.LevelWarn, func(d *secretDoc, data *platformSecretData, rev uint64) {
				nr := *d.data.Rotation
				nr.SettledAt, nr.RetireAt = time.Time{}, time.Time{}
				if nr.FellBackAt.IsZero() {
					nr.FellBackAt = now
				}
				data.Rotation = &nr
			}, "platform secret rotation: edges sign with the previous key again; it does not retire, and the retire grace starts over once every live edge signs with the new key",
				"phase_rev", r.PhaseRev, "edges", older.String())
			return false
		}
		if now.Before(r.RetireAt) {
			return true
		}
		if ok, _ := s.secretInPlace(r); ok {
			s.secretTransition(ctx, r, "retire", slog.LevelInfo, func(d *secretDoc, data *platformSecretData, rev uint64) {
				data.PreviousSecret, data.Rotation = "", nil
				data.LastCompleted = nil
				data.LastRotation = &RotationRecord{ID: r.ID, StartedAt: r.StartedAt, CompletedAt: now, Rev: rev}
			}, "platform secret rotation complete: the previous key is retired")
			return false
		}
		watch = true
	}
	// Waiting for the phase's revision to settle, or for a retirement that
	// is due.
	if st := s.rotationStatus(d, now); st.Stalled {
		s.logStall(r, st)
	}
	return watch
}

// secretTransition applies change to the stored document if it still
// holds rotation r in the same phase and revision (a compare-and-swap; a
// mismatch is a no-op), and logs msg on success at level, with attrs.
func (s *Service) secretTransition(ctx context.Context, r *secretRotation, step string, level slog.Level,
	change func(d *secretDoc, data *platformSecretData, rev uint64), msg string, attrs ...any) {
	var applied *secretRotation
	rev, err := s.store.Update(ctx, func(tx store.Tx) error {
		d, err := readSecretDoc(tx)
		if err != nil {
			return err
		}
		cur := d.rotation()
		if cur == nil || cur.ID != r.ID || cur.Phase != r.Phase || cur.PhaseRev != r.PhaseRev || !cur.SettledAt.Equal(r.SettledAt) {
			return nil // changed meanwhile
		}
		data := d.data
		change(d, &data, uint64(tx.Rev()))
		if err := writeSecretDoc(tx, d, data); err != nil {
			return err
		}
		applied = data.Rotation
		if applied == nil {
			applied = &secretRotation{ID: r.ID}
		}
		return nil
	})
	if err != nil {
		if ctx.Err() == nil {
			s.noteSecretFailure(r, step, err)
		}
		return
	}
	s.clearSecretFailure()
	if applied == nil {
		return
	}
	attrs = append([]any{"id", r.ID, "rev", uint64(rev)}, attrs...)
	if !applied.RetireAt.IsZero() {
		attrs = append(attrs, "retire_at", applied.RetireAt)
	}
	s.log.Log(ctx, level, msg, attrs...)
	if s.secrets.stallKeyIs(r) {
		s.log.Info("platform secret rotation no longer stalled", "id", r.ID, "phase", r.Phase)
	}
	s.clearSecretLogState()
}

func (st *secretState) stallKeyIs(r *secretRotation) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.stallKey == r.ID+"/"+r.Phase
}

// noteSecretFailure records a failing phase change; it is logged at most
// once a minute and shown in the status (WaitingFor).
func (s *Service) noteSecretFailure(r *secretRotation, step string, err error) {
	st := s.secrets
	now := s.now()
	key := r.ID + "/" + r.Phase
	st.mu.Lock()
	if st.failKey != key {
		st.failKey, st.failSince, st.failLogged = key, now, time.Time{}
	}
	st.failErr = truncate(err.Error(), maxLastErrorLen)
	logIt := now.Sub(st.failLogged) >= secretErrorLogEvery
	if logIt {
		st.failLogged = now
	}
	st.mu.Unlock()
	if logIt {
		s.log.Error("platform secret rotation: phase change failed", "id", r.ID, "phase", r.Phase, "step", step, "err", err)
	}
}

func (s *Service) clearSecretFailure() {
	st := s.secrets
	st.mu.Lock()
	st.failKey, st.failErr = "", ""
	st.mu.Unlock()
}

// clearSecretLogState forgets the logged stall and failure.
func (s *Service) clearSecretLogState() {
	st := s.secrets
	st.mu.Lock()
	st.stallKey, st.failKey, st.failErr = "", "", ""
	st.mu.Unlock()
}

// logStall logs a stalled phase once per rotation and phase.
func (s *Service) logStall(r *secretRotation, status *SecretRotationStatus) {
	key := r.ID + "/" + r.Phase
	st := s.secrets
	st.mu.Lock()
	first := st.stallKey != key
	st.stallKey = key
	st.mu.Unlock()
	if first {
		s.log.Warn("platform secret rotation stalled", "id", r.ID, "phase", r.Phase, "since", r.waitingSince(),
			"stalled_since", status.StalledSince, "waiting_for", status.WaitingFor)
	}
}

// secretSettled reports whether the revision of r's phase has settled: it
// is in place (secretInPlace) and has been for the settle hold, counted
// from since. The count starts over when a live edge runs an older config,
// or did after it began (an edge without a config, such as a new one, does
// not touch it). When not settled it says what the phase waits for.
func (s *Service) secretSettled(r *secretRotation) (since time.Time, ok bool, waitingFor string) {
	_, older := s.edgesBefore(r.PhaseRev)
	_, until := s.lastEdgeBefore(r.PhaseRev)
	inPlace, waitingFor := s.secretInPlace(r)
	now := s.now()
	key := fmt.Sprintf("%s/%s/%d", r.ID, r.Phase, r.PhaseRev)
	st := s.secrets
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.placeKey != key || older.n > 0 || until.After(st.inPlace) {
		st.placeKey, st.inPlace = key, time.Time{}
	}
	if !inPlace {
		return time.Time{}, false, waitingFor
	}
	if st.inPlace.IsZero() {
		st.inPlace = now
	}
	if until := st.inPlace.Add(st.settleHold); now.Before(until) {
		return st.inPlace, false, fmt.Sprintf("revision %d, which every live edge runs, to stay in place until %s (an edge's watchdog may still revert it)",
			r.PhaseRev, until.Format(time.RFC3339))
	}
	return st.inPlace, true, ""
}

// secretInPlace reports whether the revision of r's phase is in place: it
// was published, the rollout's stable revision is at least it (when the Hub
// serves rollout targets), and every live edge runs it or a later revision
// of the store's epoch. It also waits until edges had one live window to
// report since the control plane started (the Hub learns its edges from
// their reports) and, for a phase that has not settled, until this process
// has compiled a revision and that one is in place (only those carry the
// rotation's keys for sure: a build without rotation support may have run
// between; it signs with the new key in phase sign all the same, so a
// settled phase does not ask for it). When not in place it says what it
// waits for.
func (s *Service) secretInPlace(r *secretRotation) (bool, string) {
	started, ready := s.reportWindow() // tunnel_edges.go
	if started.IsZero() {
		return false, "the control plane's background loops are not running"
	}
	if s.now().Before(ready) {
		return false, fmt.Sprintf("the control plane started at %s; waiting until %s for edges to report",
			started.Format(time.RFC3339), ready.Format(time.RFC3339))
	}
	first := s.secrets.firstInput.Load()
	if first == 0 {
		return false, "this control plane has not compiled a revision yet"
	}
	rev := r.PhaseRev
	if r.SettledAt.IsZero() {
		rev = max(rev, first)
	}
	ep := s.store.Epoch()
	cur := s.hub.Current()
	switch {
	case cur == nil || cur.Epoch != ep:
		return false, fmt.Sprintf("revision %d is not published yet (nothing of this store is)", rev)
	case cur.Rev < rev:
		return false, fmt.Sprintf("revision %d is not published yet (published %d)", rev, cur.Rev)
	}
	if ro := s.rolloutState(); ro.Enforced {
		switch {
		case ro.Seeding || !ro.StableKnown || ro.Epoch != ep:
			return false, "the rollout's stable revision is not known yet (control plane starting)"
		case ro.Stable < rev:
			w := fmt.Sprintf("the rollout of revision %d: stable revision %d, candidate %d %s", rev, ro.Stable, ro.Candidate, ro.Phase)
			if ro.StageName != "" {
				w += " in stage " + ro.StageName
			}
			if ro.Halt != "" {
				w += ": " + ro.Halt
			}
			if ro.SeedHold != "" {
				w += ": " + ro.SeedHold
			}
			return false, w
		}
	}
	if behind, _ := s.edgesBefore(rev); behind.n > 0 {
		return false, fmt.Sprintf("edges that do not run revision %d yet: %s", rev, behind.String())
	}
	return true, ""
}

// edgeNames is a list of edges for a message: the first maxWaitingEdges,
// each with what add was told about it, and how many there are.
type edgeNames struct {
	names []string
	n     int
}

func (l *edgeNames) add(id, what string) {
	if l.n++; l.n <= maxWaitingEdges {
		if what != "" {
			id += " (" + what + ")"
		}
		l.names = append(l.names, id)
	}
}

func (l *edgeNames) String() string {
	s := strings.Join(l.names, ", ")
	if l.n > len(l.names) {
		s += fmt.Sprintf(" and %d more", l.n-len(l.names))
	}
	return s
}

// edgesBefore returns the live edges that do not run revision rev of the
// store's epoch or a later one, with what they run and whether they
// rejected or reverted rev or a later revision (an edge never takes a
// revision its watchdog reverted again, only another one). older are those
// of them that run a config all the same, an older one or another store's:
// an edge without any config signs and accepts nothing.
func (s *Service) edgesBefore(rev uint64) (behind, older edgeNames) {
	ep := s.store.Epoch()
	refused := func(v configsync.Version) bool { return v.Epoch == ep && v.Rev >= rev }
	for _, e := range s.hub.EdgesWithoutSummary() {
		if !e.Live || (e.Applied.Epoch == ep && e.Applied.Rev >= rev) {
			continue
		}
		what := fmt.Sprintf("runs %d", e.Applied.Rev)
		switch {
		case e.Applied == configsync.Version{}:
			what = "runs no config"
		case e.Applied.Epoch != ep:
			what = "runs another store's config"
		}
		switch {
		case e.Reverted != nil && refused(e.Reverted.From):
			what += fmt.Sprintf(", reverted %d", e.Reverted.From.Rev)
		case e.Rejected != nil && refused(*e.Rejected):
			what += fmt.Sprintf(", rejected %d", e.Rejected.Rev)
		}
		behind.add(e.EdgeID, what)
		if e.Applied != (configsync.Version{}) {
			older.add(e.EdgeID, what)
		}
	}
	return behind, older
}

// lastEdgeBefore returns the edge that last stopped running a config older
// than revision rev of the store's epoch, and when (Hub.LastBefore).
func (s *Service) lastEdgeBefore(rev uint64) (edge string, until time.Time) {
	return s.hub.LastBefore(configsync.Version{Epoch: s.store.Epoch(), Rev: rev})
}

// waitingSince is when r began to wait for what it waits for now: the
// start of its phase, the first fall back after phase sign settled, or the
// retire time that passed. The stall bound counts from it.
func (r *secretRotation) waitingSince() time.Time {
	switch {
	case !r.SettledAt.IsZero():
		return r.RetireAt
	case !r.FellBackAt.IsZero():
		return r.FellBackAt
	}
	return r.PhaseSince
}

// rotationStatus describes the readable rotation of d at now, or nil.
func (s *Service) rotationStatus(d *secretDoc, now time.Time) *SecretRotationStatus {
	r := d.rotation()
	if r == nil {
		return nil
	}
	st := &SecretRotationStatus{ID: r.ID, Phase: r.Phase, StartedAt: r.StartedAt, PhaseSince: r.PhaseSince, PhaseRev: r.PhaseRev}
	if !r.FellBackAt.IsZero() {
		at := r.FellBackAt
		st.FellBackAt = &at
	}
	st.NextPhase = "retire"
	if r.Phase == rotationPhaseAccept {
		st.NextPhase = "sign"
	}
	waiting := false
	if r.SettledAt.IsZero() {
		_, ok, w := s.secretSettled(r)
		waiting, st.WaitingFor = !ok, w
	} else {
		settled, due := r.SettledAt, r.RetireAt
		st.SettledAt, st.NextPhaseDue = &settled, &due
		if now.Before(due) {
			st.WaitingFor = "the retire grace: clearances and challenges issued with the previous key expire"
		} else {
			ok, w := s.secretInPlace(r)
			waiting, st.WaitingFor = !ok, w
		}
	}
	if st.WaitingFor == "" {
		st.WaitingFor = "the next check of the rotation loop"
	}
	s.secrets.mu.Lock()
	failing := s.secrets.failKey == r.ID+"/"+r.Phase && s.secrets.failErr != ""
	if failing {
		st.WaitingFor = "the phase change keeps failing: " + s.secrets.failErr
	}
	s.secrets.mu.Unlock()
	if since := r.waitingSince().Add(s.secrets.stallAfter); (waiting || failing) && now.After(since) {
		st.Stalled, st.StalledSince = true, &since
	}
	return st
}

// PlatformSecretStatus returns the state of platform secret rotation.
func (s *Service) PlatformSecretStatus(ctx context.Context) (PlatformSecretStatus, error) {
	out := PlatformSecretStatus{RetireGrace: s.secrets.retireGrace, StallAfter: s.secrets.stallAfter}
	d, err := s.readSecretDocView(ctx)
	if err != nil || d == nil {
		return out, err
	}
	since := d.since.UTC()
	out.SecretSince = &since
	out.LastRotation, out.LastCompletedRotation = d.data.LastRotation, d.data.LastCompleted
	out.Unreadable = d.unreadable
	out.Rotation = s.rotationStatus(d, s.now())
	if l := d.data.lastCompleted(); l != nil && l.Rev != 0 {
		_, older := s.edgesBefore(l.Rev)
		out.PreviousKeyAcceptedBy = older.String()
	}
	return out, nil
}

// RotatePlatformSecret starts a platform secret rotation: phase accept is
// committed at once (rev is its revision) and the rest follows by itself.
// It creates the secret first if the store has none. A rotation in
// progress refuses another (ErrRotationInProgress), as does a stored
// rotation this build cannot use (ErrRotationUnreadable).
func (s *Service) RotatePlatformSecret(ctx context.Context) (PlatformSecretStatus, model.Rev, error) {
	if _, err := s.platformSecret(ctx); err != nil {
		return PlatformSecretStatus{}, 0, err
	}
	var next [platformSecretLen]byte
	if _, err := rand.Read(next[:]); err != nil {
		return PlatformSecretStatus{}, 0, fmt.Errorf("control: generate platform secret: %w", err)
	}
	now := s.now()
	id := model.NewID("psr")
	rev, err := s.store.Update(ctx, func(tx store.Tx) error {
		d, err := readSecretDoc(tx)
		if err != nil {
			return err
		}
		if d.unreadable != "" {
			return fmt.Errorf("%w: %s", ErrRotationUnreadable, d.unreadable)
		}
		if r := d.rotation(); r != nil {
			return fmt.Errorf("%w: %s", ErrRotationInProgress, s.rotationSummary(d))
		}
		data := d.data
		data.NextSecret = base64.StdEncoding.EncodeToString(next[:])
		data.Rotation = &secretRotation{Format: secretRotationFormat, ID: id, Phase: rotationPhaseAccept,
			StartedAt: now, PhaseSince: now, PhaseRev: uint64(tx.Rev())}
		return writeSecretDoc(tx, d, data)
	})
	if err != nil {
		return PlatformSecretStatus{}, 0, err
	}
	s.log.Info("platform secret rotation started", "id", id, "rev", uint64(rev))
	st, err := s.PlatformSecretStatus(ctx)
	return st, rev, err
}

// AbortPlatformSecretRotation ends a rotation in phase accept: the next
// secret is dropped, so the next revision carries the signing secret's keys
// alone, as before the rotation. Past phase accept edges already sign with
// the new secret, so the rotation can only complete
// (ErrRotationNotAbortable).
func (s *Service) AbortPlatformSecretRotation(ctx context.Context) (PlatformSecretStatus, model.Rev, error) {
	now := s.now()
	var id string
	rev, err := s.store.Update(ctx, func(tx store.Tx) error {
		d, err := readSecretDoc(tx)
		if errors.Is(err, store.ErrNotFound) {
			return ErrNoRotation
		}
		if err != nil {
			return err
		}
		if d.unreadable != "" {
			return fmt.Errorf("%w: %s", ErrRotationUnreadable, d.unreadable)
		}
		r := d.rotation()
		switch {
		case r == nil:
			return ErrNoRotation
		case r.Phase != rotationPhaseAccept:
			return fmt.Errorf("%w: %s", ErrRotationNotAbortable, s.rotationSummary(d))
		}
		id = r.ID
		data := d.data
		data.NextSecret, data.Rotation = "", nil
		data.LastCompleted = data.lastCompleted() // edges may still accept the key it retired
		data.LastRotation = &RotationRecord{ID: r.ID, StartedAt: r.StartedAt, AbortedAt: now, Rev: uint64(tx.Rev())}
		return writeSecretDoc(tx, d, data)
	})
	if err != nil {
		return PlatformSecretStatus{}, 0, err
	}
	s.log.Info("platform secret rotation aborted in phase accept; edges keep the current key", "id", id, "rev", uint64(rev))
	st, err := s.PlatformSecretStatus(ctx)
	return st, rev, err
}

// rotationSummary describes the rotation of d for errors.
func (s *Service) rotationSummary(d *secretDoc) string {
	st := s.rotationStatus(d, s.now())
	if st == nil {
		return "no rotation"
	}
	msg := fmt.Sprintf("rotation %s is in phase %s since %s; next: %s", st.ID, st.Phase, st.PhaseSince.Format(time.RFC3339), st.NextPhase)
	if st.NextPhaseDue != nil {
		msg += " at " + st.NextPhaseDue.Format(time.RFC3339)
	}
	if st.WaitingFor != "" {
		msg += ", waiting for " + st.WaitingFor
	}
	return msg
}

// secretWarnings are the rotation's ConfigStatus alarms: a stalled phase
// (platform_secret_rotation_stalled), a retired key that edges still accept
// (platform_secret_previous_key_accepted), a stored rotation this build
// cannot use (platform_secret_rotation_unreadable), and the ACME account
// key's (secret_acme.go).
func (s *Service) secretWarnings(ctx context.Context) []string {
	var out []string
	if st, err := s.PlatformSecretStatus(ctx); err == nil {
		if r := st.Rotation; r != nil && r.Stalled {
			out = append(out, truncate(fmt.Sprintf("platform secret rotation %s has waited in phase %s since %s (over %s): %s (platform_secret_rotation_stalled)",
				r.ID, r.Phase, r.StalledSince.Add(-st.StallAfter).Format(time.RFC3339), st.StallAfter, r.WaitingFor), maxLastErrorLen))
		}
		if l := st.lastCompleted(); st.previousKeyOverdue(s.now()) {
			out = append(out, truncate(fmt.Sprintf("the key platform secret rotation %s retired at %s is still accepted by edges that do not run revision %d yet: %s (platform_secret_previous_key_accepted)",
				l.ID, l.CompletedAt.Format(time.RFC3339), l.Rev, st.PreviousKeyAcceptedBy), maxLastErrorLen))
		}
		if st.Unreadable != "" {
			out = append(out, truncate(fmt.Sprintf("the stored platform secret rotation cannot be used by this build (%s): configs carry the signing secret's keys only and the rotation does not advance (platform_secret_rotation_unreadable)",
				st.Unreadable), maxLastErrorLen))
		}
	}
	return append(out, s.acmeAccountWarnings()...)
}
