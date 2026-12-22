package control

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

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
// A revision has settled when it is published, the rollout's stable
// revision is at least it (when the Hub serves rollout targets) and every
// live edge runs it or a later one of the store's epoch. The loop
// (runSecrets) keeps no state that matters across restarts: every step
// reads the store, and each phase change is a compare-and-swap on the
// rotation's id, phase and revision.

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
	// defaultSecretRotationRetireGrace keeps the previous secret's keys
	// accepted after phase sign settled for the life of every clearance
	// and challenge issued with them, plus a clock allowance.
	defaultSecretRotationRetireGrace = edgeconfig.ChallengeClearanceTTL + edgeconfig.ChallengeSolveTTL + 2*time.Minute
	// secretErrorLogEvery bounds how often a failing phase change is logged.
	secretErrorLogEvery = time.Minute
	// maxWaitingEdges bounds the edges WaitingFor names.
	maxWaitingEdges = 5
)

// secretState is the rotation loop's in-memory state: options, the
// process start (edges must have had one live window to report) and log
// de-duplication. Nothing in it is needed to resume after a restart.
type secretState struct {
	tick, stallAfter, retireGrace time.Duration
	acmeTick                      time.Duration // pending ACME key resolution (secret_acme.go)

	// firstInput is the first revision this process read to compile
	// (0: none yet). Revisions at or after it were compiled by this
	// build, so they carry the rotation's keys.
	firstInput atomic.Uint64

	mu         sync.Mutex
	started    time.Time // when Run started (zero: not running)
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
	SettledAt    *time.Time `json:"settled_at,omitempty"`
	// WaitingFor says what the phase waits for; "" when nothing.
	WaitingFor string `json:"waiting_for,omitempty"`
	// Stalled: the phase has waited longer than StallAfter (alarm
	// platform_secret_rotation_stalled).
	Stalled      bool       `json:"stalled"`
	StalledSince *time.Time `json:"stalled_since,omitempty"`
}

// PlatformSecretStatus is GET /api/v1/platform_secret/rotation.
type PlatformSecretStatus struct {
	// Rotation is the rotation in progress, or nil.
	Rotation *SecretRotationStatus `json:"rotation"`
	// LastRotation is the most recent finished one, or nil.
	LastRotation *RotationRecord `json:"last_rotation"`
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

// runSecrets advances platform secret rotations until ctx ends.
func (s *Service) runSecrets(ctx context.Context) {
	t := time.NewTicker(s.secrets.tick)
	defer t.Stop()
	for {
		s.secretsTick(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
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

// secretsTick takes the next step of a rotation, if one is due.
func (s *Service) secretsTick(ctx context.Context) {
	d, err := s.readSecretDocView(ctx)
	if err != nil || d == nil {
		return // the publisher reports an unreadable secret
	}
	r := d.rotation()
	if r == nil {
		s.clearSecretLogState()
		return
	}
	now := s.now()
	if first := s.secrets.firstInput.Load(); first != 0 && r.PhaseRev <= first && r.SettledAt.IsZero() {
		// The phase began before this process compiled anything: edges may
		// run that revision as another build compiled it (a build without
		// rotation support leaves the accept-only keys out, and edges never
		// fetch the same revision again). Begin the phase anew at a
		// revision this process compiles.
		s.secretTransition(ctx, r, "restamp", func(d *secretDoc, data *platformSecretData, rev uint64) {
			nr := *d.data.Rotation
			nr.PhaseRev = rev
			data.Rotation = &nr
		}, "platform secret rotation: the phase began before this control plane started; it waits for a revision this control plane compiled")
		return
	}
	switch {
	case r.Phase == rotationPhaseAccept:
		if ok, _ := s.secretSettled(r.PhaseRev); ok {
			s.secretTransition(ctx, r, "accept to sign", func(d *secretDoc, data *platformSecretData, rev uint64) {
				data.PreviousSecret, data.Secret, data.NextSecret = data.Secret, data.NextSecret, ""
				data.SecretSince = now
				nr := *d.data.Rotation
				nr.Phase, nr.PhaseSince, nr.PhaseRev = rotationPhaseSign, now, rev
				data.Rotation = &nr
			}, "platform secret rotation: every live edge accepts the new key; edges now sign with it")
			return
		}
	case r.SettledAt.IsZero():
		if ok, _ := s.secretSettled(r.PhaseRev); ok {
			s.secretTransition(ctx, r, "settle", func(d *secretDoc, data *platformSecretData, rev uint64) {
				nr := *d.data.Rotation
				nr.SettledAt, nr.RetireAt = now, now.Add(s.secrets.retireGrace)
				data.Rotation = &nr
			}, "platform secret rotation: every live edge signs with the new key; the previous key retires at")
			return
		}
	default:
		if !now.Before(r.RetireAt) {
			s.secretTransition(ctx, r, "retire", func(d *secretDoc, data *platformSecretData, rev uint64) {
				data.PreviousSecret, data.Rotation = "", nil
				data.LastRotation = &RotationRecord{ID: r.ID, StartedAt: r.StartedAt, CompletedAt: now}
			}, "platform secret rotation complete: the previous key is retired")
		}
		return
	}
	// Waiting for the phase's revision to settle.
	if st := s.rotationStatus(d, now); st.Stalled {
		s.logStall(r, st)
	}
}

// secretTransition applies change to the stored document if it still
// holds rotation r in the same phase and revision (a compare-and-swap; a
// mismatch is a no-op), and logs msg on success.
func (s *Service) secretTransition(ctx context.Context, r *secretRotation, step string,
	change func(d *secretDoc, data *platformSecretData, rev uint64), msg string) {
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
	attrs := []any{"id", r.ID, "rev", uint64(rev)}
	if !applied.RetireAt.IsZero() {
		attrs = append(attrs, "retire_at", applied.RetireAt)
	}
	s.log.Info(msg, attrs...)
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
		s.log.Warn("platform secret rotation stalled", "id", r.ID, "phase", r.Phase, "since", r.PhaseSince,
			"stalled_since", status.StalledSince, "waiting_for", status.WaitingFor)
	}
}

// secretSettled reports whether revision rev has settled: it was
// published, the rollout's stable revision is at least it (when the Hub
// serves rollout targets), and every live edge runs it or a later
// revision of the store's epoch. It also waits until this process has
// compiled a revision (only those carry the rotation's keys for sure: a
// build without rotation support may have run between) and until edges
// had one live window to report since the control plane started (the Hub
// learns its edges from their reports). When not settled it says what it
// waits for.
func (s *Service) secretSettled(rev uint64) (bool, string) {
	now := s.now()
	s.secrets.mu.Lock()
	started := s.secrets.started
	s.secrets.mu.Unlock()
	if started.IsZero() {
		return false, "the control plane's background loops are not running"
	}
	if ready := started.Add(s.hub.LiveWindow()); now.Before(ready) {
		return false, fmt.Sprintf("the control plane started at %s; waiting until %s for edges to report",
			started.Format(time.RFC3339), ready.Format(time.RFC3339))
	}
	first := s.secrets.firstInput.Load()
	if first == 0 {
		return false, "this control plane has not compiled a revision yet"
	}
	rev = max(rev, first)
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
	var behind []string
	n := 0
	for _, e := range s.hub.EdgesWithoutSummary() {
		if !e.Live || (e.Applied.Epoch == ep && e.Applied.Rev >= rev) {
			continue
		}
		n++
		if len(behind) < maxWaitingEdges {
			runs := fmt.Sprintf("runs %d", e.Applied.Rev)
			if e.Applied.Epoch != ep {
				runs = "runs another store's config"
			}
			behind = append(behind, fmt.Sprintf("%s (%s)", e.EdgeID, runs))
		}
	}
	if n > 0 {
		w := fmt.Sprintf("edges that do not run revision %d yet: %s", rev, strings.Join(behind, ", "))
		if n > len(behind) {
			w += fmt.Sprintf(" and %d more", n-len(behind))
		}
		return false, w
	}
	return true, ""
}

// rotationStatus describes the readable rotation of d at now, or nil.
func (s *Service) rotationStatus(d *secretDoc, now time.Time) *SecretRotationStatus {
	r := d.rotation()
	if r == nil {
		return nil
	}
	st := &SecretRotationStatus{ID: r.ID, Phase: r.Phase, StartedAt: r.StartedAt, PhaseSince: r.PhaseSince, PhaseRev: r.PhaseRev}
	waiting := false
	switch {
	case r.Phase == rotationPhaseAccept:
		st.NextPhase = "sign"
		ok, w := s.secretSettled(r.PhaseRev)
		waiting, st.WaitingFor = !ok, w
		if ok {
			st.WaitingFor = "the next check of the rotation loop"
		}
	case r.SettledAt.IsZero():
		st.NextPhase = "retire"
		ok, w := s.secretSettled(r.PhaseRev)
		waiting, st.WaitingFor = !ok, w
		if ok {
			st.WaitingFor = "the next check of the rotation loop"
		}
	default:
		st.NextPhase = "retire"
		settled, due := r.SettledAt, r.RetireAt
		st.SettledAt, st.NextPhaseDue = &settled, &due
		if now.Before(due) {
			st.WaitingFor = "the retire grace: clearances and challenges issued with the previous key expire"
		} else {
			st.WaitingFor = "the next check of the rotation loop"
		}
	}
	s.secrets.mu.Lock()
	failing := s.secrets.failKey == r.ID+"/"+r.Phase && s.secrets.failErr != ""
	if failing {
		st.WaitingFor = "the phase change keeps failing: " + s.secrets.failErr
	}
	s.secrets.mu.Unlock()
	if (waiting || failing) && now.Sub(r.PhaseSince) > s.secrets.stallAfter {
		since := r.PhaseSince.Add(s.secrets.stallAfter)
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
	out.LastRotation = d.data.LastRotation
	out.Unreadable = d.unreadable
	out.Rotation = s.rotationStatus(d, s.now())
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
		data.LastRotation = &RotationRecord{ID: r.ID, StartedAt: r.StartedAt, AbortedAt: now}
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
// (platform_secret_rotation_stalled), a stored rotation this build cannot
// use (platform_secret_rotation_unreadable), and the ACME account key's
// (secret_acme.go).
func (s *Service) secretWarnings(ctx context.Context) []string {
	var out []string
	if st, err := s.PlatformSecretStatus(ctx); err == nil {
		if r := st.Rotation; r != nil && r.Stalled {
			out = append(out, truncate(fmt.Sprintf("platform secret rotation %s has waited in phase %s since %s (over %s): %s (platform_secret_rotation_stalled)",
				r.ID, r.Phase, r.PhaseSince.Format(time.RFC3339), st.StallAfter, r.WaitingFor), maxLastErrorLen))
		}
		if st.Unreadable != "" {
			out = append(out, truncate(fmt.Sprintf("the stored platform secret rotation cannot be used by this build (%s): configs carry the signing secret's keys only and the rotation does not advance (platform_secret_rotation_unreadable)",
				st.Unreadable), maxLastErrorLen))
		}
	}
	return append(out, s.acmeAccountWarnings()...)
}
