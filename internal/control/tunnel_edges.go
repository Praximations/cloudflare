package control

import (
	"fmt"
	"strings"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/rollout"
)

// What the live edges make of a tunnel: what its connections use, which
// edges do not run its last change yet, and what the rollout does about it.
// An edge that is behind refuses a key or secret the change introduced, so
// the change is not done before every edge runs it.

// TunnelConnections sums a tunnel's live connections over the live edges by
// what their connectors authenticated with: what to look at before ending a
// grace, setting auth "key" or deleting a key.
type TunnelConnections struct {
	Edges          int `json:"edges"` // live edges with a connection of the tunnel
	Secret         int `json:"secret,omitempty"`
	SecretPrevious int `json:"secret_previous,omitempty"` // on the secret before the last rotation
	Key            int `json:"key,omitempty"`
	// PendingEdges are the live edges that do not run the tunnel's last
	// change yet, with a connection of it or without (an edge that refuses
	// the tunnel's connectors has none). They go by the settings before it,
	// so what they count is left out here.
	PendingEdges int `json:"pending_edges,omitempty"`
	// UnreportedEdges run the last change and do not say what their
	// connections use (they are of an older release).
	UnreportedEdges int `json:"unreported_edges,omitempty"`
}

// tunnelEdges is TunnelConnections with what the warnings need besides.
type tunnelEdges struct {
	TunnelConnections
	live     int // live edges
	unsorted int // edges with connections that are not in the counts
	// unrotated edges run a config older than the tunnel's last rotation:
	// they still take the previous secret for the current one.
	unrotated int
	// started and reportBy are set while edges may not have reported since
	// the control plane started: the Hub does not know those.
	started, reportBy time.Time
}

// reportWindow returns when this control plane's loops started, and until
// when the edges have to report since then: the Hub learns its edges from
// their reports, so before that it may not know every live edge. Both are
// zero while the loops do not run.
func (s *Service) reportWindow() (started, until time.Time) {
	s.secrets.mu.Lock()
	started = s.secrets.started
	s.secrets.mu.Unlock()
	if !started.IsZero() {
		until = started.Add(s.hub.LiveWindow())
	}
	return started, until
}

// tunnelEdges returns what the live edges report about t, the stored tunnel.
func (s *Service) tunnelEdges(t *model.Tunnel) tunnelEdges {
	edges, epoch := s.hub.TunnelEdges(t.ID), s.store.Epoch()
	older := func(e configsync.TunnelEdge, rev model.Rev) bool {
		return e.Applied.Epoch != epoch || e.Applied.Rev < uint64(rev)
	}
	out := tunnelEdges{live: len(edges)}
	if started, by := s.reportWindow(); s.now().Before(by) {
		out.started, out.reportBy = started, by
	}
	for _, e := range edges {
		if e.Connected {
			out.Edges++
		}
		if t.PreviousSecretRev != 0 && older(e, t.PreviousSecretRev) {
			out.unrotated++
		}
		switch {
		case older(e, t.ModRev):
			out.PendingEdges++
			if e.Connected {
				out.unsorted++
			}
		case !e.Connected:
		case !e.Counted:
			out.UnreportedEdges++
			out.unsorted++
		default:
			out.Secret += e.Counts.Secret
			out.SecretPrevious += e.Counts.SecretPrevious
			out.Key += e.Counts.Key
		}
	}
	return out
}

// connections is e as GET shows it: nil when there is nothing to say.
func (e tunnelEdges) connections() *TunnelConnections {
	if e.Edges == 0 && e.PendingEdges == 0 {
		return nil
	}
	return &e.TunnelConnections
}

// cut warns that a change revokes what n of e's connections authenticated
// with. what names those connections, and then says what becomes of them.
func (e tunnelEdges) cut(n int, what, then string) []TunnelWarning {
	if n == 0 && e.unsorted == 0 && e.reportBy.IsZero() {
		return nil
	}
	counts := make([]string, 0, 3)
	if n > 0 {
		counts = append(counts, plural(n, "live connection")+" authenticated with "+what)
	}
	switch e.unsorted {
	case 0:
	case 1:
		counts = append(counts, "1 edge has connections it does not sort by credential yet")
	default:
		counts = append(counts, fmt.Sprintf("%d edges have connections they do not sort by credential yet", e.unsorted))
	}
	if !e.reportBy.IsZero() {
		counts = append(counts, fmt.Sprintf("edges that have not reported since the control plane started at %s (they have until %s) may have connections it does not know of",
			stamp(e.started), stamp(e.reportBy)))
	}
	return []TunnelWarning{{WarnTunnelConnectionsCut, "connections", strings.Join(counts, "; ") + ": " + then}}
}

// cutSecret is cut for a change that revokes a secret.
func (e tunnelEdges) cutSecret(n int, what string) []TunnelWarning {
	return e.cut(n, what, "the edges detach every connection on "+what+
		" as they apply this change, and refuse its connector until it has a valid credential")
}

// cutKey is cut for a change that revokes a key. A connector started with a
// key never sends the tunnel's secret to an edge that supports keys, so a
// secret it also holds does not bring it back.
func (e tunnelEdges) cutKey(what, revoked, until string) []TunnelWarning {
	return e.cut(e.Key, what, "the edges detach every connection on "+revoked+
		" as they apply this change. Edges that support keys refuse a connector started with it from then on, even one that also holds the tunnel's secret, until "+
		until+" or it is restarted without its key")
}

func plural(n int, thing string) string {
	if n == 1 {
		return "1 " + thing
	}
	return fmt.Sprintf("%d %ss", n, thing)
}

// tunnelRollout is what the rollout does about a revision that some edges do
// not run yet.
type tunnelRollout struct {
	stuck string        // why it reaches no further edge until somebody acts; "" when it goes on
	left  time.Duration // at least how long until every edge is sent it, when it goes on
}

// tunnelRollout returns what the rollout does about revision rev, which some
// live edge does not run.
func (s *Service) tunnelRollout(rev model.Rev, now time.Time) tunnelRollout {
	if !s.hub.Targeted() {
		return tunnelRollout{} // every edge is sent the latest revision at once
	}
	r := s.rollout
	r.mu.Lock()
	seedHold := r.seedHold != ""
	r.mu.Unlock()
	st := r.ctrl.State()
	const until = ": it reaches no further edge until an operator approves the held revision, or what stopped it is reverted (GET /api/v1/config/rollout)"
	switch {
	case seedHold:
		return tunnelRollout{stuck: "every revision is on hold since the control plane started" + until}
	case st.Phase == rollout.PhaseHeld:
		return tunnelRollout{stuck: fmt.Sprintf("revision %d is held for approval", st.Candidate) + until}
	case st.Phase == rollout.PhaseHalted: // sticky: what comes next is held
		return tunnelRollout{stuck: fmt.Sprintf("the rollout of revision %d was halted", st.Candidate) + until}
	case st.Stable == 0:
		return tunnelRollout{} // the first revision goes to every edge at once
	}
	next, _ := bakes(rollout.DefaultPlan(r.lane), 0)
	if st.Phase != rollout.PhaseRolling {
		if st.Candidate >= uint64(rev) {
			next = 0 // every edge is sent it already
		}
		return tunnelRollout{left: next}
	}
	plan := rollout.DefaultPlan(st.Lane)
	every, all := bakes(plan, st.Stage)
	var passed time.Duration
	if st.Stage < len(plan) {
		passed = min(max(now.Sub(st.StageStarted), 0), plan[st.Stage].Bake)
	}
	if st.Candidate >= uint64(rev) { // configs are full state
		return tunnelRollout{left: max(every-passed, 0)}
	}
	return tunnelRollout{left: all - passed + next} // it waits for the candidate in flight
}

// bakes returns how long the stages of plan from stage on bake at least:
// before the first one that every edge is part of starts, and in all.
// (RolloutPlans, which no command sets, may differ from the default plans.)
func bakes(plan []rollout.Stage, stage int) (every, all time.Duration) {
	reached := false
	for i, s := range plan {
		reached = reached || s.Percent >= 100
		if i < stage {
			continue
		}
		if !reached {
			every += s.Bake
		}
		all += s.Bake
	}
	return every, all
}

// edgeWarnings returns the warnings about the edges that do not run t's
// last change, or its last rotation, at now, or that may be missing in e.
func (s *Service) edgeWarnings(t *model.Tunnel, e tunnelEdges, now time.Time) (out []TunnelWarning) {
	if t.PreviousSecretSHA256 != "" && e.unrotated > 0 {
		end, ro := t.PreviousSecretExpiresAt, s.tunnelRollout(t.PreviousSecretRev, now)
		edges := liveEdges(e.unrotated, e.live, "has", "have") + " not received the last secret rotation yet"
		// The grace counts from the rotation, not from when an edge gets it.
		const advice = ". Before it does, start connectors with the new secret beside the running ones, so that it always accepts one of them"
		msg := ""
		switch after := " after " + stamp(end) + " refuses the previous secret at once" + advice; {
		case !now.Before(end):
			msg = fmt.Sprintf("the grace ended at %s and %s: such an edge refuses the previous secret as soon as it does%s", stamp(end), edges, advice)
			if ro.stuck != "" {
				msg += ". Now " + ro.stuck
			}
		case ro.stuck != "":
			msg = fmt.Sprintf("%s, and %s. The grace goes on meanwhile: an edge that receives it%s", edges, ro.stuck, after)
		case !now.Add(ro.left).Before(end):
			msg = fmt.Sprintf("%s, and the rollout needs at least %s more to bring it to every edge: one that receives it%s", edges, ro.left.Round(time.Second), after)
		}
		if msg != "" {
			out = append(out, TunnelWarning{WarnTunnelGraceTooShort, "previous_secret_expires_at", msg})
		}
	}
	if e.PendingEdges > 0 {
		msg := fmt.Sprintf("%s not run the tunnel's last change yet (revision %d), and until then refuse a key or secret it introduced and accept one it revoked: "+
			"move connectors to a new credential once GET /api/v1/tunnels/%s shows no pending_edges", liveEdges(e.PendingEdges, e.live, "does", "do"), t.ModRev, t.ID)
		if ro := s.tunnelRollout(t.ModRev, now); ro.stuck != "" {
			msg += ". Now " + ro.stuck
		}
		out = append(out, TunnelWarning{WarnTunnelEdgesPending, "connections", msg})
	}
	if !e.reportBy.IsZero() {
		out = append(out, TunnelWarning{WarnTunnelConnsIncomplete, "connections", fmt.Sprintf("the control plane started at %s and edges have until %s to report: "+
			"connections, pending_edges and the warnings about them may leave edges out until then", stamp(e.started), stamp(e.reportBy))})
	}
	return out
}

// liveEdges is "<n> of <live> live edges <verb>".
func liveEdges(n, live int, one, many string) string {
	verb := many
	if n == 1 {
		verb = one
	}
	return fmt.Sprintf("%d of %s %s", n, plural(live, "live edge"), verb)
}
