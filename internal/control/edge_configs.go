package control

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/rollout"
)

// What the connected edges make of the configs they are served, for the
// operator: which of them refused one, which are of an earlier build, and
// which leave out a part of it. A fleet that is up to date and complete has
// no line. Everything is decided from fields of the edges' reports, never
// from the text of an error.

const (
	// maxRefusedLines bounds the lines about edges that refused a config; a
	// last one counts the rest.
	maxRefusedLines = 20
	// maxEdgeText bounds what a line repeats of one edge's report, in bytes.
	maxEdgeText = 300
	// refusalLogGap is the least time between two logs of new refusals, of
	// all edges together: the edges choose what they report, and how often.
	refusalLogGap = time.Minute
)

// writeAndApprove is what an operator does so that a stopped rollout goes on.
const writeAndApprove = "make any write (e.g. PATCH /api/v1/zones/{zone_id}/settings with {}) and approve its revision " +
	"if the rollout holds it (POST /api/v1/config/rollout/approve)"

// withoutZoneHSTS is how an operator turns HSTS off for all zones.
const withoutZoneHSTS = "restart the control plane with " + ControlOptionZoneHSTS + "=false"

// edgeConfigWarnings returns the ConfigStatus lines about what edges, the
// ConfigStatus's edge list, make of their configs.
func (s *Service) edgeConfigWarnings(ctx context.Context, edges []configsync.EdgeState) []string {
	s.rollout.mu.Lock()
	refusing := s.refusalsLocked(edges)
	s.rollout.mu.Unlock()
	var earlier, noHSTS, ignoring, lacking edgeNames
	for _, e := range edges {
		if !e.Live {
			continue
		}
		if e.MaxSchema == 0 {
			earlier.add(e.EdgeID, "")
		}
		if e.Applied != (configsync.Version{}) && withoutHSTS(e.Status) {
			noHSTS.add(e.EdgeID, "")
		}
		ignoring.addListed(e.EdgeID, e.IgnoredSettings)
		lacking.addListed(e.EdgeID, e.UnmetRequirements)
	}
	out := s.refusedLines(refusing)
	if earlier.n > 0 {
		out = append(out, fmt.Sprintf("earlier_edges: %d connected edge(s) run an earlier build: %s. Such an edge refuses a whole config, "+
			"for all zones, if it holds a setting that the edge does not know. Upgrade them before the control plane is upgraded again.",
			earlier.n, earlier.String()))
	}
	if noHSTS.n > 0 {
		if zones := s.hstsForEdges(ctx); zones > 0 {
			out = append(out, fmt.Sprintf("zone hsts: %d connected edge(s) are too old for HSTS: %s. Such an edge refuses every config "+
				"with HSTS, for all zones, and it is on for %d zone(s). Upgrade them, or %s, then %s.", noHSTS.n, noHSTS.String(), zones, s.takeHSTSOut(), writeAndApprove))
		}
	}
	if ignoring.n > 0 {
		out = append(out, fmt.Sprintf("ignored_settings: %d connected edge(s) ignore settings of their config that they do not know: %s. "+
			"They serve without them. Upgrade them to use these settings.", ignoring.n, ignoring.String()))
	}
	if lacking.n > 0 {
		out = append(out, fmt.Sprintf("unmet_requirements: %d connected edge(s) do not have what some zones need: %s. For a name that "+
			"starts with %q they answer the DNS queries of the zones that need it with REFUSED, for every other name the HTTP(S) requests "+
			"with 503 (edge_too_old). They serve all other zones. Upgrade them.", lacking.n, lacking.String(), edgeconfig.RequiresDNS))
	}
	return out
}

// addListed adds an edge that reported names, if there are any: quoted, for
// the edge chose them, and with "..." at the end if there can be more. Every
// edge can report long ones, so only those of the edges shown are quoted.
func (l *edgeNames) addListed(id string, names []string) {
	if len(names) == 0 {
		return
	}
	var out string
	if l.n < maxWaitingEdges {
		q := make([]string, len(names))
		for i, n := range names {
			q[i] = strconv.Quote(n)
		}
		out = strings.Join(q, ", ")
		if len(out) > maxEdgeText || len(names) >= configsync.MaxListedSettings {
			out = truncate(out, maxEdgeText) + ", ..."
		}
	}
	l.add(id, out)
}

// refusal is a revision that a connected edge refuses now, and why.
type refusal struct {
	configsync.EdgeState
	refused configsync.Version // names no revision if the edge could not read even that
	reason  string
	back    bool // the edge ran it and went back because of faults
	unsent  bool // this control plane has not served the edge that revision
}

// edgeNote is what the rollout loop remembers of an edge's reports.
type edgeNote struct {
	ran    uint64             // the highest revision of this store it ran
	logged configsync.Version // the last refusal whose line was logged,
	unsent bool               // which line it was,
	reason string             // and why: the only thing that tells two unreadable configs apart
}

// refusalsLocked returns what the connected ones of edges refuse now. An edge
// can report the last config it refused until it restarts, and it reports the
// last one it went back from after that too. Either counts while the edge
// should run that revision, or has run no later one.
func (s *Service) refusalsLocked(edges []configsync.EdgeState) []refusal {
	var out []refusal
	r, epoch := s.rollout, s.store.Epoch()
	st := r.ctrl.State()
	for _, e := range edges {
		if !e.Live {
			continue
		}
		ran := r.notes[e.EdgeID].ran
		if e.Applied.Epoch == epoch {
			ran = max(ran, e.Applied.Rev)
		}
		refuses := func(v configsync.Version) bool {
			return v.Epoch == epoch && v.Rev != 0 && v != e.Applied && (v.Rev == e.Target || v.Rev >= ran)
		}
		// An edge that could not read even the revision may say so from long
		// ago. While a candidate rolls to it, the rollout controller tells: it
		// knows what the edge reported before.
		behind := e.Target != 0 && e.Applied != configsync.Version{Epoch: epoch, Rev: e.Target} &&
			(st.Phase != rollout.PhaseRolling || e.Target != st.Candidate)
		rejected, reverted := e.Rejected, e.Reverted
		if e.Applied.Rev == 0 && e.MaxSchema != 0 {
			reverted = nil // an edge of this build that runs nothing takes that revision again
		}
		f := refusal{EdgeState: e}
		switch {
		case rejected != nil && unnamed(*rejected) && behind:
			f.reason = e.Error
		case rejected != nil && refuses(*rejected) && (reverted == nil || reverted.From != *rejected):
			f.refused, f.reason = *rejected, e.Error
			f.unsent = rejected.Rev > e.Served.Rev
		case reverted != nil && refuses(reverted.From):
			f.refused, f.reason, f.back = reverted.From, reverted.Reason, true
		default:
			continue
		}
		out = append(out, f)
	}
	return out
}

// unnamed reports whether v names no revision.
func unnamed(v configsync.Version) bool { return v.Rev == 0 || v.Epoch == "" }

// withoutHSTS reports whether nothing in st shows that the edge knows HSTS.
// Edges that do report the digest of the config they run; one that runs no
// config has none to report.
func withoutHSTS(st configsync.Status) bool { return st.MaxSchema == 0 && st.AppliedDigest == "" }

// refusedLines returns one line for each of l: at most maxRefusedLines, then
// one that counts the rest.
func (s *Service) refusedLines(l []refusal) []string {
	var out []string
	for i, f := range l {
		if i == maxRefusedLines {
			return append(out, fmt.Sprintf("edge_refuses_config: %d more connected edge(s) refused a config and do not run it "+
				"(GET /api/v1/config/rollout lists every edge)", len(l)-i))
		}
		out = append(out, s.refusedLine(f))
	}
	return out
}

func (s *Service) refusedLine(f refusal) string {
	what := fmt.Sprintf("revision %d", f.refused.Rev)
	if unnamed(f.refused) {
		what = "a config that it could not read"
	}
	runs := fmt.Sprintf("still runs revision %d", f.Applied.Rev)
	stays := runs + ": it serves all zones as they were then, and gets no change until it accepts one"
	switch {
	case f.Applied.Rev == 0:
		runs = "runs no config: it serves nothing"
		stays = runs
	case f.Applied.Epoch != s.store.Epoch():
		runs = "still runs a config of another store"
		stays = runs + ": it serves that one, and gets no change of this store until it accepts one"
	case !unnamed(f.refused) && f.Applied.Rev > f.refused.Rev:
		stays = fmt.Sprintf("%s, although it should go back to revision %d", runs, f.refused.Rev)
	}
	stop := fmt.Sprintf("stop the edge if nobody needs it and wait until GET /api/v1/config/status no longer shows this line (about %s)", s.hub.LiveWindow())
	do, then := "", "Then"
	cur := s.hub.Current()
	switch zones := hstsZones(cur); {
	case f.back:
		do = "It ran that revision and went back because of faults, and it now waits for the next one. " +
			"Fix what the reason names"
	case zones > 0 && withoutHSTS(f.Status):
		is := "is"
		if f.Applied.Rev == 0 {
			is = "may be"
		}
		do = fmt.Sprintf("It %s too old for HSTS, which the published config has for %d zone(s). Upgrade the edge, or %s, or %s", is, zones, s.takeHSTSOut(), stop)
	default:
		do, then = "Fix what the reason names (upgrade the edge if it is too old for that config), or "+stop, "Then, if the rollout stopped,"
		if f.MaxSchema == 0 {
			do += ". The edge is of an earlier build: if the reason is a digest mismatch, that config probably has a setting that the edge does not know"
			// The published config has no HSTS, but the refused one may be
			// from before a restart that turned HSTS off.
			if withoutHSTS(f.Status) && !s.platform.ZoneHSTS && (cur == nil || f.refused.Rev != cur.Rev) {
				do += ". If that is HSTS, the edge needs no upgrade: this control plane does not send it (" + ControlOptionZoneHSTS + "=false)"
				then = "Then"
			}
		}
	}
	if f.unsent {
		return fmt.Sprintf("edge_refuses_config: edge %s refused a config that claimed to be revision %d and %s. This control plane has not sent it that revision since it started. "+
			"Its reason: %q. Something else may answer the edge in place of the control plane: check the way between them. "+
			"This refusal alone does not stop a rollout. An edge that does not take its revision stops it after the apply timeout. "+
			"An earlier process of the control plane may also have sent it that revision. If so: %s. %s %s.",
			f.EdgeID, f.refused.Rev, runs, truncate(f.reason, maxEdgeText), do, then, writeAndApprove)
	}
	return fmt.Sprintf("edge_refuses_config: edge %s refused %s and %s. A rollout stops when this edge refuses its revision, certificate "+
		"renewals included. Its reason: %q. %s. %s %s.", f.EdgeID, what, stays, truncate(f.reason, maxEdgeText), do, then, writeAndApprove)
}

// logRefusalsLocked logs the line of each edge that refuses a config, once
// for each refusal and at most every refusalLogGap; what an edge still
// refuses then is logged then. It also notes what the edges run.
func (s *Service) logRefusalsLocked(edges []configsync.EdgeState) {
	r, now := s.rollout, s.now()
	notes := make(map[string]edgeNote, len(edges)) // without the edges that the Hub forgot
	for _, e := range edges {
		n := r.notes[e.EdgeID]
		if e.Applied.Epoch == s.store.Epoch() {
			n.ran = max(n.ran, e.Applied.Rev)
		}
		notes[e.EdgeID] = n
	}
	r.notes = notes
	if now.Before(r.nextRefusals) {
		return
	}
	var fresh []refusal
	for _, f := range s.refusalsLocked(edges) {
		n := notes[f.EdgeID]
		if n.logged != f.refused || n.unsent != f.unsent || unnamed(f.refused) && n.reason != f.reason {
			fresh = append(fresh, f)
			n.logged, n.unsent, n.reason = f.refused, f.unsent, f.reason
			notes[f.EdgeID] = n
		}
	}
	if fresh != nil {
		r.nextRefusals = now.Add(refusalLogGap)
	}
	for _, l := range s.refusedLines(fresh) {
		s.log.Warn(l)
	}
}

// takeHSTSOut is what comes before the write that takes HSTS out of the
// published config.
func (s *Service) takeHSTSOut() string {
	if s.platform.ZoneHSTS {
		return withoutZoneHSTS
	}
	return "let the next write take HSTS out (this control plane runs with " + ControlOptionZoneHSTS + "=false)"
}

// hstsForEdges returns how many zones' HSTS the edges are served, or will be
// with the next write.
func (s *Service) hstsForEdges(ctx context.Context) int {
	if n := hstsZones(s.hub.Current()); n > 0 || !s.platform.ZoneHSTS {
		return n
	}
	n, _ := s.hstsEnabledZones(ctx) // ConfigStatus says so if the store cannot be read
	return n
}
