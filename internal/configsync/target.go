package configsync

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// Per-edge targets (staged rollout, docs/DECISIONS.md D3).
//
// With HubOptions.Target the Hub serves each edge the config of its target
// revision rather than the latest one: during a rollout most edges still
// run the stable revision while a canary runs the candidate, and after an
// abort every edge goes back to the stable revision, which can be older
// than what an edge runs. The Hub therefore keeps the latest config plus up
// to MaxRetained-1 older ones of the same epoch, with their wire encodings
// computed once. Eviction never drops the latest config or a pinned
// revision (Pin: the rollout's stable and candidate), so a target the
// caller pinned is always retained.
//
// An edge's long-poll (HTTP) or Next (SourceFor) returns as soon as the
// edge's target differs from the version it has, newer or older; Retarget
// wakes every waiter to re-evaluate after the caller's targets changed. A
// target of 0 holds the edge: it is served nothing and keeps what it runs.
// Without HubOptions.Target nothing changes: every edge gets the latest
// config once it is newer than the edge's.

// MaxRetained is the most published configs the Hub keeps, the latest
// included. Pin honours at most MaxRetained-1 revisions.
const MaxRetained = 16

// Retained returns the published config at version v if the Hub still holds
// it (v's epoch is the current one and the revision was not evicted), or
// nil. The result must not be modified.
func (h *Hub) Retained(v Version) *edgeconfig.Config {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.cur == nil || h.cur.cfg.Epoch != v.Epoch {
		return nil
	}
	if p := h.retained[v.Rev]; p != nil {
		return p.cfg
	}
	return nil
}

// Pin sets the revisions of the current epoch that eviction must keep (for
// a rollout: the stable revision and the candidate), replacing earlier
// pins. Revision 0 is ignored; of more than MaxRetained-1 revisions the
// highest are kept. Pinning a revision that is not retained has no effect
// until a config with that revision is published.
func (h *Hub) Pin(revs ...uint64) {
	pins := make([]uint64, 0, len(revs))
	for _, r := range revs {
		if r != 0 {
			pins = append(pins, r)
		}
	}
	slices.Sort(pins)
	pins = slices.Compact(pins)
	if n := len(pins) - (MaxRetained - 1); n > 0 {
		pins = pins[n:]
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.pins = pins
}

// Retarget wakes every edge waiting for a config so that it re-evaluates
// its target (HubOptions.Target). Call it after the targets changed.
func (h *Hub) Retarget() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.wakeLocked()
}

// Targeted reports whether the Hub serves per-edge targets
// (HubOptions.Target is set).
func (h *Hub) Targeted() bool { return h.target != nil }

// wakeLocked advances the generation and wakes every waiter.
func (h *Hub) wakeLocked() {
	h.gen++
	close(h.wake)
	h.wake = make(chan struct{})
}

// evictLocked drops the oldest retained configs that are neither the latest
// nor pinned until at most MaxRetained remain.
func (h *Hub) evictLocked() {
	for len(h.retained) > MaxRetained {
		var victim uint64
		found := false
		for rev := range h.retained {
			if rev == h.cur.cfg.Rev || slices.Contains(h.pins, rev) {
				continue
			}
			if !found || rev < victim {
				victim, found = rev, true
			}
		}
		if !found {
			return // unreachable: pins are fewer than MaxRetained
		}
		delete(h.retained, victim)
	}
}

// targetOf asks HubOptions.Target for the target of edgeID, whose last
// reported cohort is reported (the registry's cohort replaces it). It must
// be called without the Hub's lock held.
func (h *Hub) targetOf(edgeID, reported string) (uint64, bool) {
	cohort := reported
	if h.cohort != nil {
		if c, ok := h.cohort(edgeID); ok {
			cohort = c
		}
	}
	return h.target(edgeID, cohort)
}

// resolveLocked maps an answer of HubOptions.Target to the config to serve:
// nil to hold (or when nothing is published). exact reports that the config
// is the edge's explicit target, which is served whenever it differs from
// the edge's version, even if older.
func (h *Hub) resolveLocked(rev uint64, ok bool) (p *published, exact bool) {
	switch {
	case !ok:
		return h.cur, false
	case rev == 0:
		return nil, false
	}
	if p := h.retained[rev]; p != nil {
		return p, true
	}
	return h.cur, false // not retained: today's behaviour, the latest
}

// reportedCohortLocked returns the cohort edgeID last reported.
func (h *Hub) reportedCohortLocked(edgeID string) string {
	if rec := h.edges[edgeID]; rec != nil {
		return rec.st.Cohort
	}
	return ""
}

// nextFor blocks until the config edge edgeID should run differs from have
// and returns it, or returns ctx's error once ctx ends. Without
// HubOptions.Target it is next. offerAgainLocked tells of the one exception.
func (h *Hub) nextFor(ctx context.Context, edgeID string, have Version) (*published, error) {
	if h.target == nil {
		return h.next(ctx, have)
	}
	for {
		h.mu.Lock()
		gen, wake := h.gen, h.wake
		reported := h.reportedCohortLocked(edgeID)
		h.mu.Unlock()

		rev, ok := h.targetOf(edgeID, reported) // hooks run without the lock

		h.mu.Lock()
		stale := h.gen != gen // a Publish (eviction) or Retarget raced the hook
		var (
			p     *published
			exact bool
		)
		if !stale {
			p, exact = h.resolveLocked(rev, ok)
			if exact && Of(p.cfg) == have {
				p = h.offerAgainLocked(edgeID, p)
			}
		}
		h.mu.Unlock()
		if stale {
			// Ask again, unless the caller gave up: under constant churn
			// (Publish or Retarget faster than one hook call) the select
			// below would never be reached.
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			continue
		}
		if p != nil && (exact && Of(p.cfg) != have || !exact && have.OlderThan(p.cfg)) {
			return p, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-wake:
		}
	}
}

// offerAgainLocked returns what to serve an edge that says it has its target
// p. An edge of an earlier build says so too after it refused a config that
// only claimed to be p, and never asks for p then. If this Hub has not served
// it p, it is served the config it runs: that changes nothing on the edge,
// which asks for p next.
func (h *Hub) offerAgainLocked(edgeID string, p *published) *published {
	rec := h.edges[edgeID]
	if rec == nil || !rec.early || *rec.st.Rejected != Of(p.cfg) || !rec.served.OlderThan(p.cfg) || rec.st.Applied.Epoch != p.cfg.Epoch {
		return p
	}
	if runs := h.retained[rec.st.Applied.Rev]; runs != nil {
		return runs
	}
	return p
}

// fillTargets sets Target on every state: the revision the Hub serves the
// edge now. Called without the Hub's lock held.
func (h *Hub) fillTargets(states []EdgeState) {
	type answer struct {
		rev uint64
		ok  bool
	}
	var answers []answer
	if h.target != nil {
		answers = make([]answer, len(states))
		for i := range states {
			answers[i].rev, answers[i].ok = h.target(states[i].EdgeID, states[i].Cohort)
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for i := range states {
		p := h.cur
		if answers != nil {
			p, _ = h.resolveLocked(answers[i].rev, answers[i].ok)
		}
		if p != nil {
			states[i].Target = p.cfg.Rev
		}
	}
}

// SourceFor returns a Source for the in-process edge edgeID. Unlike the Hub
// itself, its Next serves the edge its target revision exactly as the poll
// endpoint does (HubOptions.Target; newer or older than the edge's), and it
// counts as a poll for liveness: the edge is marked seen when Next is called
// and every MaxWait while it waits. Report records st as the edge's status
// (an empty st.EdgeID is filled in; another edge's ID is an error). The
// result also implements FeedSource (the Hub's feed).
func (h *Hub) SourceFor(edgeID string) Source { return &edgeSource{h: h, id: edgeID} }

// edgeSource is the Source of one in-process edge.
type edgeSource struct {
	h  *Hub
	id string
}

func (s *edgeSource) Next(ctx context.Context, have Version) (*edgeconfig.Config, error) {
	if err := CheckEdgeID(s.id); err != nil {
		return nil, err
	}
	for {
		s.h.touch(s.id)
		wctx, cancel := context.WithTimeout(ctx, s.h.maxWait)
		p, err := s.h.nextFor(wctx, s.id, have)
		cancel()
		switch {
		case err == nil:
			s.h.noteServed(s.id, p)
			return p.cfg, nil
		case ctx.Err() != nil:
			return nil, ctx.Err()
		case !errors.Is(err, context.DeadlineExceeded):
			return nil, err
		}
		// One "long-poll" ran out: poll again, which refreshes liveness.
	}
}

func (s *edgeSource) Report(_ context.Context, st Status) error {
	if st.EdgeID == "" {
		st.EdgeID = s.id
	}
	if st.EdgeID != s.id {
		return fmt.Errorf("configsync: status for edge %q reported through source of edge %q", st.EdgeID, s.id)
	}
	return s.h.report(st, time.Time{}, true)
}

func (s *edgeSource) NextFeed(ctx context.Context, have FeedVersion) (*Feed, error) {
	return s.h.NextFeed(ctx, have)
}
