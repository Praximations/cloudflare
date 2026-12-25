package configsync

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// Limits on what edges may report. They bound the Hub's memory no matter
// what (possibly misbehaving) edges send. Free text (Error, Reverted.Reason)
// and the Unhealthy list are truncated; every other limit rejects the
// status (Report fails; Handler answers 400). Edges bound their reports
// with the same constants, so a conforming edge is never rejected.
const (
	// MaxEdgeIDLen is the longest accepted edge ID, in bytes.
	MaxEdgeIDLen = 128
	// MaxEdges is the most edges the Hub tracks. When the table is full,
	// edges that are no longer live are forgotten to make room.
	MaxEdges = 10000
	// MaxStatusError bounds Status.Error and Status.Reverted.Reason, in
	// bytes; longer messages are truncated.
	MaxStatusError = 4 << 10
	// MaxUnhealthy bounds Status.Unhealthy; longer lists are truncated.
	MaxUnhealthy = 4096
	// MaxCohortLen bounds Status.Cohort, in bytes.
	MaxCohortLen = 64
	// MaxLabels bounds the entries of Status.Labels; each key is 1 to
	// MaxLabelKeyLen bytes and each value at most MaxLabelValueLen bytes.
	MaxLabels        = 64
	MaxLabelKeyLen   = 64
	MaxLabelValueLen = 256
	// MaxAlarms bounds Status.Alarms.
	MaxAlarms = 64
	// MaxTunnels bounds Status.Tunnels and Status.TunnelAuth.
	MaxTunnels = 4096
	// MaxStatusEntryLen bounds each entry of Status.Unhealthy,
	// Status.Tunnels and Status.Alarms, and the IDs of Status.TunnelAuth,
	// in bytes.
	MaxStatusEntryLen = 256
	// MaxListedSettings bounds Status.IgnoredSettings and
	// Status.UnmetRequirements; longer lists, and entries longer than
	// MaxStatusEntryLen, are truncated.
	MaxListedSettings = 8
	// MaxSummaryBytes bounds Status.Summary (the telemetry summary), in
	// bytes; it must be valid JSON.
	MaxSummaryBytes = 64 << 10

	// Unexported names kept for brevity inside the package.
	maxStatusError = MaxStatusError
	maxUnhealthy   = MaxUnhealthy
	maxDigestLen   = 128 // Status.AppliedDigest; longer than any digest
)

// Defaults for HubOptions.
const (
	defaultLiveWindow = 90 * time.Second
	defaultMaxWait    = 60 * time.Second
	// maxRecheck is the longest WaitApplied goes without re-evaluating, so
	// that edges expiring from the live set are noticed.
	maxRecheck = time.Second
)

var errTooManyEdges = errors.New("configsync: too many edges")

// HubOptions configures a Hub. The zero value is usable.
type HubOptions struct {
	// LiveWindow is how long after its last report or poll an edge counts
	// as live. Default 90s.
	LiveWindow time.Duration
	// EdgeToken is the bearer token edges must present to Handler
	// (shared-token mode, for dev and simple deployments). "" disables
	// authentication. Ignored when Authorize is set.
	EdgeToken string
	// Authorize, if set, replaces EdgeToken with per-edge authorization:
	// every poll and feed request must carry a bearer token for which
	// Authorize(token, edgeID) reports true, where edgeID is the request's
	// edge_id. It is called concurrently and must not block for long.
	Authorize func(token, edgeID string) bool
	// Cohort, if set, gives the rollout cohort of an edge from a registry
	// (the control plane's node registry). When ok, cohort replaces the
	// cohort the edge reports in Edges, so an edge cannot put itself in a
	// cohort (e.g. canary); otherwise the reported one stays. It is called
	// concurrently, without the Hub's lock held, and must not block for long.
	Cohort func(edgeID string) (cohort string, ok bool)
	// Target, if set, makes distribution per edge (staged rollout, see
	// target.go): it gives the revision of the current epoch that edge
	// edgeID should run. cohort is the cohort the edge last reported, or
	// the registry's (Cohort) where it knows the edge.
	//   - ok false: the edge gets the latest published config (as without
	//     Target).
	//   - ok true, rev 0: hold. The edge is served nothing new and keeps
	//     what it runs; its long-poll keeps waiting. Never the latest.
	//   - ok true, rev retained (Retained): exactly that config, even when
	//     it is older than the edge's (a revert).
	//   - ok true, rev not retained: the latest published config.
	// It is called concurrently, without the Hub's lock held, and must not
	// block for long. Call Retarget whenever its answers may have changed.
	Target func(edgeID, cohort string) (rev uint64, ok bool)
	// MaxWait caps how long one long-poll request is held open. Default 60s.
	MaxWait time.Duration
	// Logger defaults to slog.Default().
	Logger *slog.Logger
	// Now is the clock used for liveness. Default time.Now.
	Now func() time.Time
}

// Hub is the control-plane end of config distribution. It holds the current
// config, serves it to edges in-process (Hub implements Source) and over HTTP
// (Handler), and tracks the status each edge reports. With HubOptions.Target
// it serves each edge its own target revision (target.go).
type Hub struct {
	liveWindow time.Duration
	maxWait    time.Duration
	tokenSum   *[sha256.Size]byte // nil when authentication is disabled
	authorize  func(token, edgeID string) bool
	cohort     func(edgeID string) (string, bool)
	target     func(edgeID, cohort string) (uint64, bool)
	log        *slog.Logger
	now        func() time.Time // replaceable in tests
	recheck    time.Duration    // replaceable in tests

	mu       sync.Mutex
	cur      *published
	retained map[uint64]*published // configs of cur's epoch by revision, cur included; at most MaxRetained
	pins     []uint64              // revisions eviction keeps (Pin)
	gen      uint64                // advanced by every Publish and Retarget
	wake     chan struct{}         // closed and replaced by every Publish and Retarget
	changed  chan struct{}         // closed and replaced by every Publish and Report
	edges    map[string]*edgeRecord

	feed     *publishedFeed // nil before the first PublishFeed
	feedWake chan struct{}  // closed and replaced by every PublishFeed

	// Telemetry summaries kept for the summary reader (summaries.go).
	sumReader       bool   // QueueSummaries or SummariesSince was called: keep a backlog
	sumSeq          uint64 // Seq of the last summary queued
	sumHanded       uint64 // Seq of the last summary SummariesSince handed out
	backlogBytes    int    // bytes of the queued summaries that are not their edge's newest
	maxBacklogBytes int    // bound of backlogBytes: maxSummaryBacklogBytes (replaceable in tests)
	sumEvicted      uint64 // summaries dropped unread
}

// published is a config together with its wire encoding, computed once.
type published struct {
	cfg *edgeconfig.Config
	gz  []byte
}

type edgeRecord struct {
	st       Status
	served   Version   // see EdgeState.Served
	early    bool      // see EdgeState.RejectedEarly
	sent     time.Time // the send time of the request that brought st; zero: unknown
	lastSeen time.Time
	// sums are the edge's summaries the reader has not read yet, oldest
	// first (summaries.go); the newest shares its bytes with st.Summary
	// until a status without a summary replaces st.
	sums []queuedSummary
	past []pastVersion // what the edge ran before st.Applied, oldest first (past.go)
}

// EdgeState is what the Hub knows about one edge.
type EdgeState struct {
	Status
	LastSeen time.Time `json:"last_seen"`
	Live     bool      `json:"live"`
	// Target is the revision the Hub serves this edge now: its target
	// (HubOptions.Target) or the latest config. 0 while the edge is held or
	// nothing is published.
	Target uint64 `json:"target"`
	// Served is the highest revision this Hub served the edge (Handler,
	// SourceFor). An edge that reports with Hub.Report counts as served the
	// latest config: Hub.Next does not know who asks.
	Served Version `json:"-"`
	// RejectedEarly: when the edge first reported this refusal (Rejected and
	// Error), this Hub had not served it that revision. What it refused came
	// from an earlier process of the control plane, or from something that
	// answers in place of the control plane and can name any number. If the
	// edge refuses the revision itself for the same reason later, that looks
	// the same. Never set for a refusal that names no revision, nor for one
	// with AlarmWatchdogNoFallback: the edge took that config, so it was
	// genuine.
	RejectedEarly bool `json:"-"`
}

// RejectedError reports that a live edge failed to load a config that
// WaitApplied was waiting for.
type RejectedError struct {
	EdgeID  string
	Version Version
	Err     string
}

func (e *RejectedError) Error() string {
	return fmt.Sprintf("configsync: edge %q rejected config %s/%d: %s", e.EdgeID, e.Version.Epoch, e.Version.Rev, e.Err)
}

// NewHub returns a Hub with no config published yet.
func NewHub(o HubOptions) *Hub {
	if o.LiveWindow <= 0 {
		o.LiveWindow = defaultLiveWindow
	}
	if o.MaxWait <= 0 {
		o.MaxWait = defaultMaxWait
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	h := &Hub{
		liveWindow: o.LiveWindow,
		maxWait:    o.MaxWait,
		authorize:  o.Authorize,
		cohort:     o.Cohort,
		target:     o.Target,
		log:        o.Logger.With("component", "configsync.hub"),
		now:        o.Now,
		recheck:    maxRecheck,
		retained:   make(map[uint64]*published),
		wake:       make(chan struct{}),
		changed:    make(chan struct{}),
		edges:      make(map[string]*edgeRecord),
		feedWake:   make(chan struct{}),

		maxBacklogBytes: maxSummaryBacklogBytes,
	}
	if o.EdgeToken != "" && o.Authorize == nil {
		sum := sha256.Sum256([]byte(o.EdgeToken))
		h.tokenSum = &sum
	}
	return h
}

// LiveWindow returns how long after its last report or poll an edge counts
// as live.
func (h *Hub) LiveWindow() time.Duration { return h.liveWindow }

// Publish makes c the current config and wakes every waiter. c must not be
// modified afterwards. A config that is not newer than the current one (same
// epoch, revision not higher) is ignored, as is one that cannot be encoded
// or whose epoch edgeconfig.CheckEpoch refuses (longer than
// edgeconfig.MaxEpochLen, or not valid UTF-8, which edges would receive
// changed); in each case the current config stays in place. Published configs are
// retained by revision for per-edge targets (see Retained and Pin); a new
// epoch drops the retained configs of the old one.
func (h *Hub) Publish(c *edgeconfig.Config) {
	if c == nil {
		h.log.Error("publish: nil config ignored")
		return
	}
	if err := edgeconfig.CheckEpoch(c.Epoch); err != nil { // edges would refuse it at decode
		h.log.Error("publish: config ignored; keeping current", "rev", c.Rev, "err", err)
		return
	}
	gz, err := edgeconfig.EncodeGzip(c)
	if err != nil {
		h.log.Error("publish: config cannot be encoded; keeping current", "epoch", c.Epoch, "rev", c.Rev, "err", err)
		return
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	if h.cur != nil {
		prev := Of(h.cur.cfg)
		if !prev.OlderThan(c) {
			h.log.Warn("publish: config not newer than current; ignored",
				"epoch", c.Epoch, "rev", c.Rev, "current_rev", prev.Rev)
			return
		}
		if prev.Epoch != c.Epoch {
			h.log.Warn("publish: epoch changed (store reset)", "old_epoch", prev.Epoch, "epoch", c.Epoch)
			clear(h.retained)
		}
	}
	h.cur = &published{cfg: c, gz: gz}
	h.retained[c.Rev] = h.cur
	h.evictLocked()
	h.log.Info("config published", "epoch", c.Epoch, "rev", c.Rev, "digest", c.Digest, "bytes", len(gz))
	h.wakeLocked()
	h.notifyLocked()
}

// Current returns the current config, or nil before the first Publish.
func (h *Hub) Current() *edgeconfig.Config {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.cur == nil {
		return nil
	}
	return h.cur.cfg
}

// Next implements Source: it returns the current config as soon as it is
// newer than have, or ctx's error once ctx ends. It ignores HubOptions.Target
// (it serves the latest config; for tests and dev). An in-process edge that
// takes part in staged rollouts uses SourceFor instead.
func (h *Hub) Next(ctx context.Context, have Version) (*edgeconfig.Config, error) {
	p, err := h.next(ctx, have)
	if err != nil {
		return nil, err
	}
	return p.cfg, nil
}

func (h *Hub) next(ctx context.Context, have Version) (*published, error) {
	for {
		h.mu.Lock()
		cur, wake := h.cur, h.wake
		h.mu.Unlock()
		if cur != nil && have.OlderThan(cur.cfg) {
			return cur, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-wake:
		}
	}
}

// Report implements Source: it records st as the latest status of edge
// st.EdgeID and marks the edge as seen now; a new telemetry summary is also
// queued for the summary reader (QueueSummaries, SummariesSince). A
// status that breaks the
// reporting limits (see MaxCohortLen and the constants around it) is
// rejected with an error that names the limit; Error, Reverted.Reason and
// Unhealthy are truncated instead.
func (h *Hub) Report(_ context.Context, st Status) error { return h.report(st, time.Time{}, false) }

// report is Report for a status that a request whose send time the edge
// stamped (pollRequest.Sent; zero: unknown, as for Report) brought: a new
// summary is queued with it (EdgeSummary.Sent). noted says that noteServed is
// told what the edge is served.
func (h *Hub) report(st Status, sent time.Time, noted bool) error {
	if err := CheckEdgeID(st.EdgeID); err != nil {
		return err
	}
	if err := checkStatus(&st); err != nil {
		return err
	}
	st = sanitizeStatus(st)

	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.now()
	rec, ok := h.edges[st.EdgeID]
	if !ok {
		if err := h.makeRoomLocked(now); err != nil {
			return err
		}
		rec = &edgeRecord{}
		h.edges[st.EdgeID] = rec
	}
	h.queueSummaryLocked(rec, &rec.st, &st, sent)
	rec.noteApplied(st.Applied, now)
	if !noted && h.cur != nil {
		rec.serve(h.cur)
	}
	// A refusal told again counts from the first time.
	if r, was := st.Rejected, rec.st.Rejected; r == nil || was == nil || *r != *was || st.Error != rec.st.Error {
		if sent.Before(rec.sent) {
			// A later report came first: the edge may have taken that
			// revision since. If it still refuses it, or its clock went
			// back, its next request says so again.
			st.Rejected, st.Error, r = nil, "", nil
		}
		rec.early = r != nil && r.Epoch != "" && r.Rev != 0 && (r.Epoch != rec.served.Epoch || r.Rev > rec.served.Rev) &&
			(*r != st.Applied || !slices.Contains(st.Alarms, AlarmWatchdogNoFallback))
	}
	rec.st, rec.sent = st, sent
	rec.lastSeen = now
	h.notifyLocked()
	return nil
}

// noteServed notes that edgeID gets p; call it before p is sent, so that the
// edge's refusal of p comes later. Edges report before they first ask for a
// config, so the edge is known.
func (h *Hub) noteServed(edgeID string, p *published) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if rec := h.edges[edgeID]; rec != nil {
		rec.serve(p)
	}
}

func (rec *edgeRecord) serve(p *published) {
	if rec.served.OlderThan(p.cfg) {
		rec.served = Of(p.cfg)
	}
}

// touch marks a known edge as seen now. It reports whether the edge is known.
func (h *Hub) touch(edgeID string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	rec, ok := h.edges[edgeID]
	if ok {
		rec.lastSeen = h.now()
		h.notifyLocked()
	}
	return ok
}

// makeRoomLocked ensures a new edge fits, forgetting edges that are no
// longer live if the table is full.
func (h *Hub) makeRoomLocked(now time.Time) error {
	if len(h.edges) < MaxEdges {
		return nil
	}
	for id, rec := range h.edges {
		if !h.isLive(rec, now) {
			h.forgetSummariesLocked(rec)
			delete(h.edges, id)
		}
	}
	if len(h.edges) >= MaxEdges {
		return errTooManyEdges
	}
	return nil
}

// notifyLocked wakes WaitApplied and Changed callers so they re-evaluate.
func (h *Hub) notifyLocked() {
	close(h.changed)
	h.changed = make(chan struct{})
}

// Changed returns a channel that is closed at the next Publish, Report or
// poll by a known edge, for callers that re-evaluate the edges' state when
// it may have changed (the control plane's rollout loop) instead of only
// on a timer. Each call returns the channel of the current generation; a
// caller takes a new one after each wake-up. A burst of changes closes one
// channel, so callers should still bound how often they re-evaluate.
func (h *Hub) Changed() <-chan struct{} {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.changed
}

func (h *Hub) isLive(rec *edgeRecord, now time.Time) bool {
	return now.Sub(rec.lastSeen) <= h.liveWindow
}

// WaitApplied blocks until every live edge has applied revision rev (or
// later) of the current epoch. It returns nil at once when no edge is live,
// a *RejectedError as soon as a live edge reports that it rejected a config
// at or after rev without having applied one, and ctx's error if ctx ends
// first. A rejection of a config that this Hub had not served the edge
// (EdgeState.RejectedEarly) does not count. Edges that stop reporting drop
// out of the live set after LiveWindow and are no longer waited for.
func (h *Hub) WaitApplied(ctx context.Context, rev uint64) error {
	tick := time.NewTicker(h.recheck)
	defer tick.Stop()
	for {
		h.mu.Lock()
		done, err := h.appliedLocked(rev, h.now())
		wake := h.changed
		h.mu.Unlock()
		if done {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-wake:
		case <-tick.C:
		}
	}
}

// appliedLocked evaluates the WaitApplied condition for rev at time now.
func (h *Hub) appliedLocked(rev uint64, now time.Time) (bool, error) {
	var (
		epoch    string
		pending  bool
		rejected *RejectedError
	)
	if h.cur != nil {
		epoch = h.cur.cfg.Epoch
	}
	for id, rec := range h.edges {
		if !h.isLive(rec, now) {
			continue
		}
		st := &rec.st
		if h.cur == nil {
			pending = true
			continue
		}
		if st.Applied.Epoch == epoch && st.Applied.Rev >= rev {
			continue
		}
		if r := st.Rejected; r != nil && !rec.early && r.Epoch == epoch && r.Rev >= rev {
			if rejected == nil || id < rejected.EdgeID {
				rejected = &RejectedError{EdgeID: id, Version: *r, Err: st.Error}
			}
			continue
		}
		pending = true
	}
	if rejected != nil {
		return true, rejected
	}
	return !pending, nil
}

// Edges returns the state of every known edge, sorted by EdgeID. With
// HubOptions.Cohort, Cohort is the registry's where it knows the edge.
// Target is the revision the Hub serves each edge now. Every edge's
// telemetry summary (Status.Summary, up to MaxSummaryBytes) is copied:
// callers that do not read summaries use EdgesWithoutSummary. It shows
// each edge's latest summary only; SummariesSince hands a reader every
// summary received.
func (h *Hub) Edges() []EdgeState { return h.edgeStates(true) }

// EdgesWithoutSummary is Edges with Status.Summary and Status.TunnelAuth
// left nil (TunnelEdges reads the latter; the summary-drop counter,
// SummaryDropped, is kept). It is for callers that
// run often and never read summaries (the rollout and fleet loops, status
// endpoints): copying up to 64 KiB per edge is most of the cost of Edges
// on a large fleet (BenchmarkHubEdges).
func (h *Hub) EdgesWithoutSummary() []EdgeState { return h.edgeStates(false) }

// edgeStates is Edges, with the summaries copied only if summaries.
func (h *Hub) edgeStates(summaries bool) []EdgeState {
	h.mu.Lock()
	now := h.now()
	out := make([]EdgeState, 0, len(h.edges))
	for _, rec := range h.edges {
		st := rec.st
		if !summaries {
			st.Summary = nil // before the copy: cloneStatus clones it
			st.TunnelAuth = nil
		}
		out = append(out, EdgeState{
			Status:        cloneStatus(st),
			LastSeen:      rec.lastSeen,
			Live:          h.isLive(rec, now),
			Served:        rec.served,
			RejectedEarly: rec.early,
		})
	}
	h.mu.Unlock()
	if h.cohort != nil {
		for i := range out {
			if c, ok := h.cohort(out[i].EdgeID); ok {
				out[i].Cohort = c
			}
		}
	}
	h.fillTargets(out)
	slices.SortFunc(out, func(a, b EdgeState) int { return strings.Compare(a.EdgeID, b.EdgeID) })
	return out
}

// CheckEdgeID returns why id cannot be an edge ID, or nil: it has 1 to
// MaxEdgeIDLen bytes of valid UTF-8 without control characters. With a shared
// token an edge chooses its own ID, and a line break in one would forge lines
// in the texts operators read.
func CheckEdgeID(id string) error {
	switch {
	case id == "":
		return errors.New("configsync: edge ID is required")
	case len(id) > MaxEdgeIDLen:
		return fmt.Errorf("configsync: edge ID longer than %d bytes", MaxEdgeIDLen)
	case !utf8.ValidString(id):
		return errors.New("configsync: edge ID is not valid UTF-8")
	case strings.ContainsFunc(id, unicode.IsControl):
		return errors.New("configsync: edge ID holds a control character")
	}
	return nil
}

// errStatusLimit marks a status rejected for breaking a reporting limit.
var errStatusLimit = errors.New("configsync: status exceeds a reporting limit")

// checkStatus enforces the reporting limits that reject a status (the
// truncated fields are handled by sanitizeStatus). It does not quote the
// offending values.
func checkStatus(st *Status) error {
	fail := func(format string, args ...any) error {
		return fmt.Errorf("%w: "+format, append([]any{errStatusLimit}, args...)...)
	}
	if len(st.Cohort) > MaxCohortLen {
		return fail("cohort of %d bytes (limit %d)", len(st.Cohort), MaxCohortLen)
	}
	if len(st.Labels) > MaxLabels {
		return fail("%d labels (limit %d)", len(st.Labels), MaxLabels)
	}
	for k, v := range st.Labels {
		if k == "" || len(k) > MaxLabelKeyLen {
			return fail("label key of %d bytes (limit 1 to %d)", len(k), MaxLabelKeyLen)
		}
		if len(v) > MaxLabelValueLen {
			return fail("label value of %d bytes (limit %d)", len(v), MaxLabelValueLen)
		}
	}
	type epoch struct{ what, epoch string }
	epochs := []epoch{{"applied", st.Applied.Epoch}}
	if r := st.Rejected; r != nil {
		epochs = append(epochs, epoch{"rejected", r.Epoch})
	}
	if r := st.Reverted; r != nil {
		epochs = append(epochs, epoch{"reverted.from", r.From.Epoch}, epoch{"reverted.to", r.To.Epoch})
	}
	for _, x := range epochs {
		if len(x.epoch) > edgeconfig.MaxEpochLen {
			return fail("%s epoch of %d bytes (limit %d)", x.what, len(x.epoch), edgeconfig.MaxEpochLen)
		}
	}
	if len(st.Alarms) > MaxAlarms {
		return fail("%d alarms (limit %d)", len(st.Alarms), MaxAlarms)
	}
	if len(st.Tunnels) > MaxTunnels {
		return fail("%d tunnels (limit %d)", len(st.Tunnels), MaxTunnels)
	}
	if err := checkTunnelAuth(st.TunnelAuth, fail); err != nil { // tunnelauth.go
		return err
	}
	for _, l := range []struct {
		what string
		list []string
	}{{"unhealthy", st.Unhealthy}, {"tunnels", st.Tunnels}, {"alarms", st.Alarms}} {
		for _, x := range l.list {
			if len(x) > MaxStatusEntryLen {
				return fail("%s entry of %d bytes (limit %d)", l.what, len(x), MaxStatusEntryLen)
			}
		}
	}
	if len(st.Summary) > MaxSummaryBytes {
		return fail("summary of %d bytes (limit %d)", len(st.Summary), MaxSummaryBytes)
	}
	if len(st.Summary) > 0 && !json.Valid(st.Summary) {
		return fail("summary is not valid JSON")
	}
	return nil
}

// sanitizeStatus returns a private copy of st with informational fields
// truncated to their limits.
func sanitizeStatus(st Status) Status {
	st = cloneStatus(st)
	st.Error = clipText(st.Error, maxStatusError)
	st.AppliedDigest = clipText(st.AppliedDigest, maxDigestLen)
	if st.Reverted != nil {
		st.Reverted.Reason = clipText(st.Reverted.Reason, maxStatusError)
	}
	if len(st.Unhealthy) > maxUnhealthy {
		st.Unhealthy = st.Unhealthy[:maxUnhealthy:maxUnhealthy]
	}
	st.IgnoredSettings = clipList(st.IgnoredSettings)
	st.UnmetRequirements = clipList(st.UnmetRequirements)
	slices.SortFunc(st.TunnelAuth, compareTunnelAuth) // for TunnelEdges
	return st
}

// clipList truncates l to MaxListedSettings entries of at most
// MaxStatusEntryLen bytes, in place.
func clipList(l []string) []string {
	if len(l) > MaxListedSettings {
		l = l[:MaxListedSettings:MaxListedSettings]
	}
	for i := range l {
		l[i] = clipText(l[i], MaxStatusEntryLen)
	}
	return l
}

// clipText truncates s to at most n bytes without splitting a UTF-8
// sequence.
func clipText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "")
}

// cloneStatus returns a copy of st that shares no memory with it.
func cloneStatus(st Status) Status {
	if st.Rejected != nil {
		r := *st.Rejected
		st.Rejected = &r
	}
	st.Unhealthy = slices.Clone(st.Unhealthy)
	st.Labels = maps.Clone(st.Labels)
	st.Alarms = slices.Clone(st.Alarms)
	st.IgnoredSettings = slices.Clone(st.IgnoredSettings)
	st.UnmetRequirements = slices.Clone(st.UnmetRequirements)
	if st.Reverted != nil {
		r := *st.Reverted
		st.Reverted = &r
	}
	st.Tunnels = slices.Clone(st.Tunnels)
	st.TunnelAuth = slices.Clone(st.TunnelAuth)
	st.Summary = slices.Clone(st.Summary)
	return st
}
