package rollout

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// Change budget (capability map C12 "change budgets"; O9 "change budgets
// cap the rate"; replay R3c).
//
// Check compares a candidate with the stable revision only. A task that
// deletes zones one at a time, each deletion under MaxShrinkPercent and
// each waiting until the previous one is stable, passes it step by step,
// however many steps there are (R3c removed 60% of the zones that way). The
// budget remembers the item counts of the stable revisions of the last
// Limits.BudgetWindow and holds a candidate that would leave a section with
// more than MaxShrinkPercent fewer items than the MOST it had in that window
// (RuleBudgetShrink), or empty a section that had items in it
// (RuleBudgetEmptied). MinItems, Exempt and the shrink percentage are
// Check's: the budget applies the per-change rules to a longer span. Items
// are counted as the shrink rule counts them (SectionStats.Synthesized
// aside).
//
// Why the most items in the window, and not the revision that was stable
// when the window began: items created inside the window and deleted again
// would never count (a cleanup that removes what an import added earlier in
// the window, or R3c, whose zones are created seconds before the deletions).
// The maximum is the strict choice: churn that adds and then removes more
// than MaxShrinkPercent of a section within the window is held too.
//
// Removals (review finding guard-budget-count-only-evasion): counts alone
// are net of additions, so deletions interleaved with additions of other
// objects (a cleanup task running while tenants onboard, or a task that
// recreates placeholders) never fall below the peak. For the keyed sections
// (keyedSections: zones, lists, tunnels and edge addresses, objects named
// once and rarely recreated, whose loss is silent absence) the budget also
// counts, by name, the members each stable revision removed from the one
// before it, plus those the candidate removes from the stable revision, and
// holds once the removals within the window exceed MaxShrinkPercent of the
// most members the section had (RuleBudgetShrink too). That also holds a
// replacement of more than MaxShrinkPercent of a keyed section in one
// revision, which the net per-change rule cannot see. Content sections
// (records, list entries, rules...) stay net: their members are edited in
// place, and a refreshed feed or an edited record is not a removal. A
// transition whose previous config is unknown (after a restart) counts its
// net decrease, a lower bound.
//
// Why shrink and emptied only, not grow: growth harms by crashing or slowing
// what loads it, which the staged rollout's gates see at the canary of the
// step that crosses a limit, and each step has been through a canary. A
// deletion harms by silent absence (NXDOMAIN, 404, a withdrawn prefix),
// which no health gate sees, so only a budget stops a paced one.
//
// Window: a stable revision counts while it was stable at some time within
// the last BudgetWindow; the window slides, so a deletion stops counting
// once the revision before it was superseded more than BudgetWindow ago.
//
// Holds are sticky (review finding guard-budget-hold-expires): once the
// budget held a candidate (Hold), the window stops sliding at that time
// until a new stable revision is recorded. Otherwise the hold would expire
// with the window, and the next unrelated write, which carries the held
// deletion (configs are full state), would roll it out without an
// approval. Any revision that becomes stable meanwhile resolves the hold:
// it was approved (see below), it passed the budget with the window held,
// or its content is the stable revision's (a revert).
//
// Approval: an operator who approves a held candidate accepts everything it
// changed. When that revision becomes stable the history restarts from it
// (Approve), so the accepted change no longer counts.
//
// Bounds: at most maxBudgetEntries stable revisions are kept. Past that the
// two oldest merge, keeping each section's larger count, the earlier
// revision's start and its removals (so the later one's removals keep
// counting), which can only make the budget stricter (an old peak or
// removal counts a little longer), never looser. Each entry holds one
// integer per section and one per keyed section.
//
// A Budget is not safe for concurrent use; the control plane serialises it
// under its rollout lock and persists State in its rollout state file, so a
// restart does not reset the budget (nor a hold).

// maxBudgetEntries bounds the stable revisions a Budget keeps.
const maxBudgetEntries = 64

// keyedSections are the sections whose members the change budget also
// counts by identity (see "Removals" above), in report order.
var keyedSections = []string{"zones", "lists", "tunnels", "edge_addrs"}

// eachKey calls f with the identity of every member of keyed section s of
// c: a zone's or a list's name, a tunnel's ID, an edge address's IP.
func eachKey(c *edgeconfig.Config, s string, f func(string)) {
	if c == nil {
		return
	}
	switch s {
	case "zones":
		for i := range c.Zones {
			f(c.Zones[i].Name)
		}
	case "lists":
		for i := range c.Lists {
			f(c.Lists[i].Name)
		}
	case "tunnels":
		for i := range c.Tunnels {
			f(c.Tunnels[i].ID)
		}
	case "edge_addrs":
		for i := range c.Platform.EdgeAddrs {
			f(c.Platform.EdgeAddrs[i].IP)
		}
	}
}

// removedKeys returns, for each keyed section, how many members of prev
// next no longer has (by identity). O(members) per call.
func removedKeys(prev, next *edgeconfig.Config) map[string]int {
	out := make(map[string]int, len(keyedSections))
	if prev == nil {
		return out
	}
	for _, s := range keyedSections {
		have := make(map[string]struct{})
		eachKey(next, s, func(k string) { have[k] = struct{}{} })
		n := 0
		eachKey(prev, s, func(k string) {
			if _, ok := have[k]; !ok {
				n++
			}
		})
		if n > 0 {
			out[s] = n
		}
	}
	return out
}

// BudgetEntry is one stable revision the change budget remembers: when it
// became stable, how many items each section had, and how many members of
// each keyed section the stable revisions had removed since the history
// began, up to and including this one (cumulative, by identity).
type BudgetEntry struct {
	Rev     uint64         `json:"rev"`
	Since   time.Time      `json:"since"`
	Items   map[string]int `json:"items"`
	Removed map[string]int `json:"removed,omitempty"`
}

// BudgetState is a Budget's history, as State returns it and RestoreBudget
// takes it back (the control plane's rollout state file).
type BudgetState struct {
	Epoch   string        `json:"epoch"`
	Entries []BudgetEntry `json:"entries"` // oldest first
	// Held is when the budget last held a candidate (Hold), until a new
	// stable revision is recorded; zero: none.
	Held time.Time `json:"held,omitzero"`
}

// BudgetView is what the budget counts at a time: the stable revisions of
// the window (oldest first), when the oldest became stable, the most items
// each section had in them, the members of each keyed section they removed
// (omitted when none), and, while a hold keeps the window from sliding,
// when the budget held a candidate.
type BudgetView struct {
	Revisions []uint64       `json:"revisions"`
	Since     time.Time      `json:"since,omitzero"`
	Peak      map[string]int `json:"peak,omitempty"`
	Removed   map[string]int `json:"removed,omitempty"`
	Held      time.Time      `json:"held,omitzero"`
}

// Budget is the change budget's history of stable revisions (see above).
// The zero value is an empty budget.
type Budget struct {
	epoch    string
	entries  []BudgetEntry // oldest first; the last is the latest stable revision recorded
	approved uint64        // see Approve
	held     time.Time     // see Hold
}

// Stable records c as the stable revision since at and forgets what the
// window (ending at at) no longer covers. prev is the config of the stable
// revision c follows, nil if unknown: the members c removed from it are
// counted by identity when it is the revision recorded last, by net
// decrease otherwise. It reports whether the history changed: not for a
// revision already recorded (or older than the last one), nor for nil. A
// new epoch (a reset store) starts a new history; so does the revision
// passed to Approve. A new revision ends a hold (Hold).
func (b *Budget) Stable(c, prev *edgeconfig.Config, at time.Time, window time.Duration) bool {
	if c == nil || c.Rev == 0 {
		return false
	}
	if c.Epoch != b.epoch {
		b.epoch, b.entries, b.approved = c.Epoch, nil, 0
	} else if n := len(b.entries); n > 0 && b.entries[n-1].Rev >= c.Rev {
		return false
	}
	b.held = time.Time{}
	if n := len(b.entries); n > 0 && at.Before(b.entries[n-1].Since) {
		at = b.entries[n-1].Since // the clock went back: keep the history ordered
	}
	if b.approved != 0 && c.Rev >= b.approved {
		if c.Rev == b.approved {
			b.entries = nil // the operator accepted what this revision changed
		}
		b.approved = 0
	}
	e := BudgetEntry{Rev: c.Rev, Since: at, Items: itemCounts(c)}
	if n := len(b.entries); n > 0 {
		last := b.entries[n-1]
		var step map[string]int
		if prev != nil && prev.Epoch == c.Epoch && prev.Rev == last.Rev {
			step = removedKeys(prev, c)
		} else {
			step = netDecrease(last, e.Items)
		}
		for _, s := range keyedSections {
			if r := last.Removed[s] + step[s]; r > 0 {
				if e.Removed == nil {
					e.Removed = make(map[string]int, len(keyedSections))
				}
				e.Removed[s] = r
			}
		}
	}
	b.entries = append(b.entries, e)
	if i := b.first(at, window); i > 0 {
		b.entries = slices.Delete(b.entries, 0, i)
	}
	for len(b.entries) > maxBudgetEntries {
		b.entries[1] = mergeEntries(b.entries[0], b.entries[1])
		b.entries = slices.Delete(b.entries, 0, 1)
	}
	return true
}

// netDecrease returns, for each keyed section, how many fewer items it has
// in items than in entry e: the removals of a transition whose previous
// config is unknown (a lower bound).
func netDecrease(e BudgetEntry, items map[string]int) map[string]int {
	out := make(map[string]int, len(keyedSections))
	for _, s := range keyedSections {
		if d := e.Items[s] - items[s]; d > 0 {
			out[s] = d
		}
	}
	return out
}

// mergeEntries merges a and the next entry b: b's revision, a's start, each
// section's larger count, and a's removals (cumulative: b's own removals
// then count for as long as the merged entry is in the window).
func mergeEntries(a, b BudgetEntry) BudgetEntry {
	m := BudgetEntry{Rev: b.Rev, Since: a.Since, Items: maps.Clone(a.Items), Removed: maps.Clone(a.Removed)}
	if m.Items == nil {
		m.Items = make(map[string]int, len(b.Items))
	}
	for s, n := range b.Items {
		m.Items[s] = max(m.Items[s], n)
	}
	return m
}

// Approve records that an operator approved candidate rev with whatever it
// changed: when rev becomes stable (Stable), the history restarts from it.
// A later stable revision clears the mark (the approved one never became
// stable: it halted or was reverted).
func (b *Budget) Approve(rev uint64) { b.approved = rev }

// Hold records that the budget held a candidate at at: until Stable
// records a new revision, the window ends at at, however late the budget
// is checked, so the hold stays until an operator approves a revision or
// the held change is reverted (see "Holds are sticky" above). It keeps the
// earliest hold and reports whether anything changed (nothing without a
// history).
func (b *Budget) Hold(at time.Time) bool {
	if len(b.entries) == 0 || !b.held.IsZero() || at.IsZero() {
		return false
	}
	b.held = at
	return true
}

// end returns the end of the window the budget counts at now: now, or the
// time of a hold if that is earlier.
func (b *Budget) end(now time.Time) time.Time {
	if !b.held.IsZero() && b.held.Before(now) {
		return b.held
	}
	return now
}

// first returns the index of the oldest entry that was stable at some time
// within the window ending at end: entry i is stable from its Since until
// the next entry's.
func (b *Budget) first(end time.Time, window time.Duration) int {
	if window <= 0 {
		return len(b.entries) - 1
	}
	start := end.Add(-window)
	i := 0
	for i+1 < len(b.entries) && !b.entries[i+1].Since.After(start) {
		i++
	}
	return i
}

// View returns what the budget counts at now with the given window.
func (b *Budget) View(now time.Time, window time.Duration) BudgetView {
	v := BudgetView{Revisions: []uint64{}, Held: b.held}
	if len(b.entries) == 0 {
		v.Held = time.Time{}
		return v
	}
	in := b.entries[max(b.first(b.end(now), window), 0):]
	v.Since = in[0].Since
	v.Peak = make(map[string]int, len(sectionNames))
	for _, e := range in {
		v.Revisions = append(v.Revisions, e.Rev)
		for s, n := range e.Items {
			v.Peak[s] = max(v.Peak[s], n)
		}
	}
	last := b.entries[len(b.entries)-1]
	for _, s := range keyedSections {
		if r := last.Removed[s] - in[0].Removed[s]; r > 0 {
			if v.Removed == nil {
				v.Removed = make(map[string]int, len(keyedSections))
			}
			v.Removed[s] = r
		}
	}
	return v
}

// check returns the budget's violations for candidate next, whose stable
// revision prev is the per-change baseline (ps and ns are their Stats).
// For every guarded section: the shrink and emptied rules against the most
// items it had in the window's stable revisions, when that exceeds the
// stable revision's (otherwise Check already made the same comparison);
// and for a keyed section, the members removed within the window,
// including those next removes, against that peak. Sections held for
// shrinking or emptying are skipped.
func (b *Budget) check(prev, next *edgeconfig.Config, ps, ns map[string]SectionStats, held []Violation, now time.Time, l Limits) []Violation {
	if b.epoch != prev.Epoch || len(b.entries) == 0 {
		return nil
	}
	end := b.end(now)
	fi := b.first(end, l.BudgetWindow)
	in := b.entries[fi:]
	// The removals of the window up to the stable revision (normally the
	// entry recorded last), and those of the candidate.
	bi := len(b.entries) - 1
	for bi > 0 && b.entries[bi].Rev > prev.Rev {
		bi--
	}
	base, from := b.entries[bi], b.entries[min(fi, bi)]
	removed := removedKeys(prev, next)
	for _, s := range keyedSections {
		removed[s] += base.Removed[s] - from.Removed[s]
	}
	if base.Rev != prev.Rev { // the stable revision is not recorded (yet): count its net decrease
		for s, d := range netDecrease(base, itemCounts(prev)) {
			removed[s] += d
		}
	}
	window := formatWindow(l.BudgetWindow)
	if end.Before(now) {
		window += " before the hold at " + end.UTC().Format(time.RFC3339)
	}
	pct := int64(l.MaxShrinkPercent)
	var vs []Violation
	for _, s := range sectionNames {
		if s == "total" || slices.Contains(l.Exempt, s) || heldForShrink(held, s) {
			continue
		}
		peak := 0
		for _, e := range in {
			peak = max(peak, e.Items[s])
		}
		pc, n := ps[s].counted(), ns[s].counted()
		net := peak > pc && n < peak
		switch {
		case net && ns[s].Items == 0:
			vs = append(vs, Violation{Section: s, Rule: RuleBudgetEmptied, Message: fmt.Sprintf(
				"%s: %d -> 0 within %s (emptied; the change budget counts from the most it had since revision %d)", s, peak, window, in[0].Rev)})
		case net && pct > 0 && peak >= l.MinItems && int64(peak-n)*100 > pct*int64(peak):
			drop := int64(peak - n)
			vs = append(vs, Violation{Section: s, Rule: RuleBudgetShrink, Message: fmt.Sprintf(
				"%s: %d -> %d within %s (-%d%%, change budget %d%%; the most it had since revision %d)",
				s, peak, n, window, drop*100/int64(peak), pct, in[0].Rev)})
		case pct > 0 && slices.Contains(keyedSections, s):
			r := int64(removed[s])
			base := int64(max(peak, pc))
			if base > 0 && base >= int64(l.MinItems) && r*100 > pct*base {
				vs = append(vs, Violation{Section: s, Rule: RuleBudgetShrink, Message: fmt.Sprintf(
					"%s: %d removed within %s, %d%% of the %d it had at most (change budget %d%%; additions leave %d; since revision %d)",
					s, r, window, r*100/base, base, pct, n, in[0].Rev)})
			}
		}
	}
	return vs
}

// heldForShrink reports whether vs holds section s itself (not one of its
// artifacts) for shrinking or emptying.
func heldForShrink(vs []Violation, s string) bool {
	return slices.ContainsFunc(vs, func(v Violation) bool {
		return v.Section == s && v.Artifact == "" && (v.Rule == RuleShrink || v.Rule == RuleEmptied)
	})
}

// IsBudget reports whether v is a change-budget violation.
func (v Violation) IsBudget() bool { return v.Rule == RuleBudgetShrink || v.Rule == RuleBudgetEmptied }

// formatWindow renders d briefly ("1h", "90m", "1h30m0s").
func formatWindow(d time.Duration) string {
	switch {
	case d%time.Hour == 0:
		return fmt.Sprintf("%dh", d/time.Hour)
	case d%time.Minute == 0:
		return fmt.Sprintf("%dm", d/time.Minute)
	}
	return d.String()
}

// State returns a copy of the budget's history.
func (b *Budget) State() BudgetState {
	s := BudgetState{Epoch: b.epoch, Entries: make([]BudgetEntry, len(b.entries))}
	for i, e := range b.entries {
		e.Items, e.Removed = maps.Clone(e.Items), maps.Clone(e.Removed)
		s.Entries[i] = e
	}
	if len(b.entries) > 0 {
		s.Held = b.held
	}
	return s
}

// RestoreBudget returns a budget with the history s (from State), checked:
// at most maxBudgetEntries entries of increasing revisions and ordered
// times, an epoch if there are entries, no negative counts, and removals
// that never decrease (they are cumulative). Counts of sections this
// version does not know (or does not key) are dropped, as is a hold
// without a history.
func RestoreBudget(s BudgetState) (*Budget, error) {
	switch {
	case len(s.Entries) > maxBudgetEntries:
		return nil, fmt.Errorf("rollout: change budget of %d entries (the limit is %d)", len(s.Entries), maxBudgetEntries)
	case len(s.Entries) > 0 && s.Epoch == "":
		return nil, errors.New("rollout: change budget without an epoch")
	}
	b := &Budget{epoch: s.Epoch, entries: make([]BudgetEntry, 0, len(s.Entries))}
	for i, e := range s.Entries {
		switch {
		case e.Rev == 0 || e.Since.IsZero():
			return nil, fmt.Errorf("rollout: change budget entry %d has no revision or time", i)
		case i > 0 && (e.Rev <= s.Entries[i-1].Rev || e.Since.Before(s.Entries[i-1].Since)):
			return nil, fmt.Errorf("rollout: change budget entry %d (revision %d) is out of order", i, e.Rev)
		case len(e.Items) > 4*len(sectionNames) || len(e.Removed) > 4*len(sectionNames):
			return nil, fmt.Errorf("rollout: change budget entry %d has %d sections", i, max(len(e.Items), len(e.Removed)))
		}
		items := make(map[string]int, len(sectionNames))
		for sec, n := range e.Items {
			if n < 0 {
				return nil, fmt.Errorf("rollout: change budget entry %d: %s has %d items", i, sec, n)
			}
			if slices.Contains(sectionNames, sec) {
				items[sec] = n
			}
		}
		var removed map[string]int
		for sec, n := range e.Removed {
			if n < 0 {
				return nil, fmt.Errorf("rollout: change budget entry %d: %s has %d removals", i, sec, n)
			}
			if n > 0 && slices.Contains(keyedSections, sec) {
				if removed == nil {
					removed = make(map[string]int, len(keyedSections))
				}
				removed[sec] = n
			}
		}
		if i > 0 {
			for _, sec := range keyedSections {
				if removed[sec] < b.entries[i-1].Removed[sec] {
					return nil, fmt.Errorf("rollout: change budget entry %d: %s has %d removals, fewer than before", i, sec, removed[sec])
				}
			}
		}
		b.entries = append(b.entries, BudgetEntry{Rev: e.Rev, Since: e.Since, Items: items, Removed: removed})
	}
	if len(b.entries) > 0 {
		b.held = s.Held
	}
	return b, nil
}

// Last returns the latest stable revision recorded (0: none) and its epoch.
func (b *Budget) Last() (epoch string, rev uint64) {
	if len(b.entries) == 0 {
		return b.epoch, 0
	}
	return b.epoch, b.entries[len(b.entries)-1].Rev
}
