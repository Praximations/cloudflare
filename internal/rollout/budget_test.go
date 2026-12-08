package rollout

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

var budgetT0 = time.Date(2026, 2, 20, 17, 56, 0, 0, time.UTC)

// zonesRev returns a config of n zones as revision rev of epoch "ep".
func zonesRev(rev uint64, n int) *edgeconfig.Config {
	c := withZones(n)
	c.Epoch, c.Rev = "ep", rev
	return c
}

// pace records stable revisions with the given zone counts, one minute
// apart from budgetT0, as revisions 1, 2, ...; it returns the last config.
func pace(b *Budget, counts ...int) *edgeconfig.Config {
	var c *edgeconfig.Config
	for i, n := range counts {
		prev := c
		c = zonesRev(uint64(i+1), n)
		b.Stable(c, prev, budgetT0.Add(time.Duration(i)*time.Minute), time.Hour)
	}
	return c
}

// F3: deletions paced one stable revision apart, each within the per-change
// shrink rule, are held once they add up to more than the budget.
func TestBudgetHoldsPacedDeletions(t *testing.T) {
	var b Budget
	stable := pace(&b, 20, 19, 18, 17, 16) // 20% gone: at the limit, not past it
	now := budgetT0.Add(5 * time.Minute)
	next := zonesRev(6, 15)
	if vs := Check(stable, next, Limits{}); len(vs) != 0 {
		t.Fatalf("per-change guard = %v, want none (16 -> 15)", vs)
	}
	vs := CheckWithBudget(stable, next, &b, now, Limits{})
	if got := hits(vs); !slices.Equal(got, []hit{{"zones", RuleBudgetShrink}}) {
		t.Fatalf("violations = %v, want a zones budget_shrink\n%v", got, vs)
	}
	if want := "zones: 20 -> 15 within 1h (-25%, change budget 20%; the most it had since revision 1)"; vs[0].Message != want {
		t.Errorf("message = %q, want %q", vs[0].Message, want)
	}
	// One step less is within the budget.
	if vs := CheckWithBudget(zonesRev(4, 17), zonesRev(6, 16), &b, now, Limits{}); len(vs) != 0 {
		t.Errorf("20 -> 16 = %v, want none", vs)
	}
	// Disabled budget, or none: the per-change guard alone.
	if vs := CheckWithBudget(stable, next, &b, now, Limits{BudgetWindow: -1}); len(vs) != 0 {
		t.Errorf("disabled budget = %v", vs)
	}
	if vs := CheckWithBudget(stable, next, nil, now, Limits{}); len(vs) != 0 {
		t.Errorf("nil budget = %v", vs)
	}
	// A budget of another epoch says nothing.
	other := zonesRev(5, 16)
	other.Epoch = "ep2"
	if vs := CheckWithBudget(other, zonesRev(6, 15), &b, now, Limits{}); len(vs) != 0 {
		t.Errorf("other epoch = %v", vs)
	}
}

// A change that the per-change rule already holds for shrinking is not
// reported again by the budget; growth never counts against it.
func TestBudgetDedupesAndIgnoresGrowth(t *testing.T) {
	var b Budget
	stable := pace(&b, 20, 18)
	now := budgetT0.Add(2 * time.Minute)
	vs := CheckWithBudget(stable, zonesRev(3, 10), &b, now, Limits{})
	if got := hits(vs); !slices.Equal(got, []hit{{"zones", RuleShrink}}) {
		t.Fatalf("violations = %v, want the per-change shrink only", got)
	}
	if vs := CheckWithBudget(stable, zonesRev(3, 40), &b, now, Limits{}); slices.ContainsFunc(vs, func(v Violation) bool {
		return strings.HasPrefix(v.Rule, "budget")
	}) {
		t.Errorf("growth = %v, want no budget violation", vs)
	}
}

// Emptying a section the stable revision still has is Check's "emptied"
// (not reported again); emptying one the window remembers but the stable
// revision no longer has is the budget's own.
func TestBudgetEmptied(t *testing.T) {
	tunnels := func(rev uint64, zones, n int) *edgeconfig.Config {
		c := zonesRev(rev, zones)
		for i := range n {
			c.Tunnels = append(c.Tunnels, edgeconfig.Tunnel{ID: string(rune('a' + i))})
		}
		return c
	}
	var b Budget
	b.Stable(tunnels(1, 1, 1), nil, budgetT0, time.Hour)
	stable := tunnels(2, 1, 2)
	b.Stable(stable, nil, budgetT0.Add(time.Minute), time.Hour)
	vs := CheckWithBudget(stable, tunnels(3, 1, 0), &b, budgetT0.Add(2*time.Minute), Limits{})
	if got := hits(vs); !slices.Equal(got, []hit{{"tunnels", RuleEmptied}}) {
		t.Fatalf("violations = %v, want the per-change emptied only", got)
	}

	var b2 Budget
	b2.Stable(tunnels(1, 1, 1), nil, budgetT0, time.Hour)
	none := tunnels(2, 1, 0) // stable without the per-change guard's approval (e.g. limits changed)
	b2.Stable(none, nil, budgetT0.Add(time.Minute), time.Hour)
	vs = CheckWithBudget(none, tunnels(3, 2, 0), &b2, budgetT0.Add(2*time.Minute), Limits{})
	if got := hits(vs); !slices.Equal(got, []hit{{"tunnels", RuleBudgetEmptied}}) {
		t.Fatalf("violations = %v, want tunnels budget_emptied\n%v", got, vs)
	}
	if !strings.Contains(vs[0].Message, "tunnels: 1 -> 0 within 1h (emptied") {
		t.Errorf("message %q", vs[0].Message)
	}
}

// The window slides: a revision stops counting once the revision after it
// became stable more than BudgetWindow ago.
func TestBudgetWindowSlides(t *testing.T) {
	var b Budget
	stable := pace(&b, 20, 17, 16) // revision 1 (20 zones) superseded at T0+1m
	next := zonesRev(4, 15)
	for _, tc := range []struct {
		at   time.Duration // after budgetT0
		held bool
	}{
		{3 * time.Minute, true},
		{time.Minute + time.Hour - time.Nanosecond, true},
		{time.Minute + time.Hour, false}, // revision 1 was last stable an hour ago: 17 -> 15 is -11%
	} {
		vs := CheckWithBudget(stable, next, &b, budgetT0.Add(tc.at), Limits{})
		if held := len(vs) > 0; held != tc.held {
			t.Errorf("at T0+%s: violations %v, want held=%t", tc.at, vs, tc.held)
		}
	}
	// A custom window.
	if vs := CheckWithBudget(stable, next, &b, budgetT0.Add(3*time.Minute), Limits{BudgetWindow: time.Minute}); len(vs) != 0 {
		t.Errorf("1m window at T0+3m: %v, want none", vs)
	}
	// Recording a revision forgets what the window no longer covers.
	b.Stable(zonesRev(4, 15), nil, budgetT0.Add(2*time.Hour), time.Hour)
	if v := b.View(budgetT0.Add(2*time.Hour), time.Hour); !slices.Equal(v.Revisions, []uint64{3, 4}) || v.Peak["zones"] != 16 {
		t.Errorf("view after an hour = %+v, want revisions 3 and 4, peak 16", v)
	}
	if got := len(b.State().Entries); got != 2 {
		t.Errorf("%d entries kept, want 2", got)
	}
}

// Approving a held candidate accepts the cumulative change: once it is
// stable the budget counts from it. A later stable revision clears an
// approval that never became stable.
func TestBudgetApprovalResets(t *testing.T) {
	var b Budget
	stable := pace(&b, 20, 19, 18, 17, 16)
	held := zonesRev(6, 15)
	if vs := CheckWithBudget(stable, held, &b, budgetT0.Add(5*time.Minute), Limits{}); len(vs) == 0 {
		t.Fatal("not held")
	}
	b.Approve(6)
	b.Stable(held, nil, budgetT0.Add(6*time.Minute), time.Hour)
	if v := b.View(budgetT0.Add(6*time.Minute), time.Hour); !slices.Equal(v.Revisions, []uint64{6}) {
		t.Fatalf("after the approved revision: %+v, want only revision 6", v)
	}
	if vs := CheckWithBudget(held, zonesRev(7, 14), &b, budgetT0.Add(7*time.Minute), Limits{}); len(vs) != 0 {
		t.Fatalf("15 -> 14 after the approval: %v, want none", vs)
	}

	// An approval whose revision never became stable resets nothing.
	var c Budget
	pace(&c, 20, 19)
	c.Approve(5)
	c.Stable(zonesRev(6, 18), nil, budgetT0.Add(5*time.Minute), time.Hour)
	c.Stable(zonesRev(7, 17), nil, budgetT0.Add(6*time.Minute), time.Hour)
	if v := c.View(budgetT0.Add(6*time.Minute), time.Hour); len(v.Revisions) != 4 || v.Peak["zones"] != 20 {
		t.Fatalf("view %+v, want the whole history", v)
	}
	if c.approved != 0 {
		t.Errorf("approval mark %d kept past a later stable revision", c.approved)
	}
}

// Stable ignores repeats and older revisions, restarts at a new epoch, and
// keeps the history ordered when the clock goes back.
func TestBudgetStableRecording(t *testing.T) {
	var b Budget
	if b.Stable(nil, nil, budgetT0, time.Hour) {
		t.Fatal("nil recorded")
	}
	if !b.Stable(zonesRev(5, 20), nil, budgetT0, time.Hour) || b.Stable(zonesRev(5, 20), nil, budgetT0, time.Hour) ||
		b.Stable(zonesRev(4, 1), nil, budgetT0, time.Hour) {
		t.Fatal("repeat or older revision recorded")
	}
	if !b.Stable(zonesRev(6, 19), nil, budgetT0.Add(-time.Hour), time.Hour) {
		t.Fatal("newer revision not recorded")
	}
	if s := b.State(); len(s.Entries) != 2 || s.Entries[1].Since != budgetT0 {
		t.Fatalf("clock going back: %+v", s)
	}
	other := zonesRev(1, 3)
	other.Epoch = "ep2"
	if !b.Stable(other, nil, budgetT0, time.Hour) {
		t.Fatal("new epoch not recorded")
	}
	if s := b.State(); s.Epoch != "ep2" || len(s.Entries) != 1 {
		t.Fatalf("new epoch kept the old history: %+v", s)
	}
	if ep, rev := b.Last(); ep != "ep2" || rev != 1 {
		t.Fatalf("Last = %s/%d", ep, rev)
	}
}

// The history is bounded; merging the oldest entries keeps every peak (the
// budget can only get stricter).
func TestBudgetBoundedMerge(t *testing.T) {
	var b Budget
	b.Stable(zonesRev(1, 100), nil, budgetT0, time.Hour)
	for i := range 3 * maxBudgetEntries {
		b.Stable(zonesRev(uint64(i+2), 90), nil, budgetT0.Add(time.Duration(i+1)*time.Second), time.Hour)
	}
	s := b.State()
	if len(s.Entries) != maxBudgetEntries {
		t.Fatalf("%d entries, want %d", len(s.Entries), maxBudgetEntries)
	}
	if s.Entries[0].Since != budgetT0 || s.Entries[0].Items["zones"] != 100 {
		t.Fatalf("oldest entry %+v: the merged peak and start must survive", s.Entries[0])
	}
	now := budgetT0.Add(10 * time.Minute)
	vs := CheckWithBudget(zonesRev(500, 90), zonesRev(501, 79), &b, now, Limits{})
	if got := hits(vs); !slices.Equal(got, []hit{{"zones", RuleBudgetShrink}}) {
		t.Fatalf("violations %v, want the budget measured from the merged peak 100", got)
	}
}

// State and RestoreBudget round-trip through JSON; malformed histories are
// refused.
func TestBudgetStateRoundTrip(t *testing.T) {
	var b Budget
	stable := pace(&b, 20, 19, 18, 17, 16)
	raw, err := json.Marshal(b.State())
	if err != nil {
		t.Fatal(err)
	}
	var s BudgetState
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatal(err)
	}
	r, err := RestoreBudget(s)
	if err != nil {
		t.Fatal(err)
	}
	now := budgetT0.Add(5 * time.Minute)
	if vs := CheckWithBudget(stable, zonesRev(6, 15), r, now, Limits{}); len(vs) != 1 || vs[0].Rule != RuleBudgetShrink {
		t.Fatalf("restored budget: %v", vs)
	}
	// State is a copy.
	s.Entries[0].Items["zones"] = 1
	if b.State().Entries[0].Items["zones"] != 20 {
		t.Fatal("State shares its maps")
	}

	good := b.State()
	for name, mod := range map[string]func(*BudgetState){
		"too many":     func(s *BudgetState) { s.Entries = make([]BudgetEntry, maxBudgetEntries+1) },
		"no epoch":     func(s *BudgetState) { s.Epoch = "" },
		"zero rev":     func(s *BudgetState) { s.Entries[0].Rev = 0 },
		"zero time":    func(s *BudgetState) { s.Entries[0].Since = time.Time{} },
		"out of order": func(s *BudgetState) { s.Entries[1].Rev = 1 },
		"time back":    func(s *BudgetState) { s.Entries[1].Since = budgetT0.Add(-time.Hour) },
		"negative":     func(s *BudgetState) { s.Entries[2].Items["zones"] = -1 },
	} {
		bad := good
		bad.Entries = slices.Clone(good.Entries)
		for i := range bad.Entries {
			e := bad.Entries[i]
			e.Items = map[string]int{"zones": e.Items["zones"]}
			bad.Entries[i] = e
		}
		mod(&bad)
		if _, err := RestoreBudget(bad); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Unknown sections (a newer version's) are dropped, not refused.
	odd := BudgetState{Epoch: "ep", Entries: []BudgetEntry{{Rev: 1, Since: budgetT0, Items: map[string]int{"zones": 3, "future": 9}}}}
	r, err = RestoreBudget(odd)
	if err != nil || r.State().Entries[0].Items["future"] != 0 || r.State().Entries[0].Items["zones"] != 3 {
		t.Fatalf("unknown section: %v %+v", err, r)
	}
	if r, err := RestoreBudget(BudgetState{}); err != nil || len(r.State().Entries) != 0 {
		t.Fatalf("empty state: %v", err)
	}
}

// An empty or nil budget views as nothing counted.
func TestBudgetViewEmpty(t *testing.T) {
	var b Budget
	if v := b.View(budgetT0, time.Hour); len(v.Revisions) != 0 || v.Revisions == nil || !v.Since.IsZero() {
		t.Fatalf("view %+v", v)
	}
	if formatWindow(90*time.Minute) != "90m" || formatWindow(2*time.Hour) != "2h" || formatWindow(90*time.Second) != "1m30s" {
		t.Error("formatWindow")
	}
}

// namedRev returns revision rev of epoch "ep" with one zone per name.
func namedRev(rev uint64, names ...string) *edgeconfig.Config {
	c := edgeconfig.Empty()
	c.Epoch, c.Rev = "ep", rev
	for _, n := range names {
		c.Zones = append(c.Zones, edgeconfig.Zone{ID: n, Name: n})
	}
	return c
}

// seq returns prefix0 .. prefix<n-1>.
func seq(prefix string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("%s%d", prefix, i)
	}
	return out
}

// Review finding guard-budget-hold-expires: once the budget held a
// candidate (Hold), the window stops sliding until a new stable revision is
// recorded, so a later candidate carrying the same deletion is still held
// however late it comes.
func TestBudgetHoldPinsWindow(t *testing.T) {
	var b Budget
	if b.Hold(budgetT0) {
		t.Fatal("a hold without a history")
	}
	stable := pace(&b, 20, 19, 18, 17, 16)
	next := zonesRev(6, 15)
	heldAt := budgetT0.Add(5 * time.Minute)
	if vs := CheckWithBudget(stable, next, &b, heldAt, Limits{}); len(vs) != 1 || vs[0].Rule != RuleBudgetShrink {
		t.Fatalf("not held: %v", vs)
	}
	late := heldAt.Add(2 * time.Hour)
	if vs := CheckWithBudget(stable, next, &b, late, Limits{}); len(vs) != 0 {
		t.Fatalf("without a hold the window slides: %v, want none", vs)
	}
	if !b.Hold(heldAt) || b.Hold(late) {
		t.Fatal("Hold must record the first hold and keep it")
	}
	vs := CheckWithBudget(stable, next, &b, late, Limits{})
	if got := hits(vs); !slices.Equal(got, []hit{{"zones", RuleBudgetShrink}}) {
		t.Fatalf("two hours after the hold: %v, want a zones budget_shrink", vs)
	}
	if want := "zones: 20 -> 15 within 1h before the hold at 2026-02-20T18:01:00Z (-25%, change budget 20%; the most it had since revision 1)"; vs[0].Message != want {
		t.Errorf("message %q, want %q", vs[0].Message, want)
	}
	if v := b.View(late, time.Hour); !v.Held.Equal(heldAt) || v.Peak["zones"] != 20 || len(v.Revisions) != 5 {
		t.Errorf("view %+v, want the window of the hold", v)
	}
	// The hold survives State and RestoreBudget.
	r, err := RestoreBudget(b.State())
	if err != nil {
		t.Fatal(err)
	}
	if vs := CheckWithBudget(stable, next, r, late, Limits{}); len(vs) != 1 {
		t.Fatalf("restored budget: %v, want the hold kept", vs)
	}
	// A new stable revision ends the hold (here one within the budget: the
	// held deletion was reverted), and the window slides again.
	b.Stable(zonesRev(7, 16), stable, late, time.Hour)
	if v := b.View(late, time.Hour); !v.Held.IsZero() || !slices.Equal(v.Revisions, []uint64{5, 7}) {
		t.Fatalf("view after a new stable revision %+v, want no hold", v)
	}
	if vs := CheckWithBudget(zonesRev(7, 16), zonesRev(8, 15), &b, late, Limits{}); len(vs) != 0 {
		t.Fatalf("after the hold ended: %v, want none", vs)
	}
	if s := b.State(); !s.Held.IsZero() {
		t.Errorf("state keeps an ended hold: %+v", s)
	}
}

// Review finding guard-budget-count-only-evasion: the budget counts the
// members of keyed sections removed within the window by name, so
// additions of other zones do not make room for more deletions, and a
// replacement in one revision counts too.
func TestBudgetCountsRemovalsByName(t *testing.T) {
	var b Budget
	var prev *edgeconfig.Config
	at := func(rev uint64) time.Time { return budgetT0.Add(time.Duration(rev) * time.Minute) }
	record := func(names []string) {
		c := namedRev(uint64(len(b.entries)+1), names...)
		b.Stable(c, prev, at(c.Rev), time.Hour)
		prev = c
	}
	orig := seq("a", 21)
	for i := range 5 { // revision 1 with 21 zones, then a0..a3 deleted one per revision: 21 -> 17
		record(orig[i:])
	}
	cur := orig[4:]
	for _, f := range seq("f", 4) { // four other zones, one per revision: 17 -> 21
		cur = append(slices.Clone(cur), f)
		record(cur)
	}
	stable := prev
	next := namedRev(10, cur[1:]...) // a4: the fifth original zone deleted within the hour
	if vs := Check(stable, next, Limits{}); len(vs) != 0 {
		t.Fatalf("per-change guard: %v, want none (21 -> 20)", vs)
	}
	now := at(10)
	vs := CheckWithBudget(stable, next, &b, now, Limits{})
	if got := hits(vs); !slices.Equal(got, []hit{{"zones", RuleBudgetShrink}}) {
		t.Fatalf("violations %v, want a zones budget_shrink\n%v", got, vs)
	}
	if want := "zones: 5 removed within 1h, 23% of the 21 it had at most (change budget 20%; additions leave 20; since revision 1)"; vs[0].Message != want {
		t.Errorf("message %q, want %q", vs[0].Message, want)
	}
	if v := b.View(now, time.Hour); v.Removed["zones"] != 4 || v.Peak["zones"] != 21 {
		t.Errorf("view %+v, want 4 zones removed, peak 21", v)
	}
	// Removals slide out with the window: from the time revision 1 was
	// superseded an hour ago, only a1..a3 and a4 count (4 of 21).
	if vs := CheckWithBudget(stable, next, &b, at(2).Add(time.Hour), Limits{}); len(vs) != 0 {
		t.Errorf("after revision 1 left the window: %v, want none", vs)
	}
	if vs := CheckWithBudget(stable, next, &b, at(2).Add(time.Hour-time.Nanosecond), Limits{}); len(vs) != 1 {
		t.Errorf("a nanosecond earlier: %v, want held", vs)
	}

	// A replacement of five of twenty zones in one revision: the count does
	// not change, the names do.
	var c Budget
	twenty := namedRev(1, seq("a", 20)...)
	c.Stable(twenty, nil, budgetT0, time.Hour)
	for _, tc := range []struct {
		replaced int
		held     bool
	}{{4, false}, {5, true}} {
		repl := namedRev(2, append(seq("b", tc.replaced), seq("a", 20)[tc.replaced:]...)...)
		if vs := Check(twenty, repl, Limits{}); len(vs) != 0 {
			t.Fatalf("per-change guard on a replacement: %v", vs)
		}
		vs := CheckWithBudget(twenty, repl, &c, budgetT0.Add(time.Minute), Limits{})
		if held := slices.Equal(hits(vs), []hit{{"zones", RuleBudgetShrink}}); held != tc.held {
			t.Errorf("%d of 20 replaced in one revision: %v, want held=%t", tc.replaced, vs, tc.held)
		}
	}
	// Without the previous config the transition counts its net decrease.
	c.Stable(namedRev(2, append(seq("b", 8), seq("a", 20)[10:]...)...), nil, budgetT0.Add(time.Minute), time.Hour)
	if v := c.View(budgetT0.Add(time.Minute), time.Hour); v.Removed["zones"] != 2 {
		t.Errorf("unknown previous config: %d removed, want the net decrease 2", v.Removed["zones"])
	}
	// Sections that are not keyed stay net: a list whose entries are all
	// replaced loses no members (feeds refresh).
	if slices.Contains(keyedSections, "list_items") || slices.Contains(keyedSections, "records") {
		t.Error("content sections must not be keyed")
	}
}

// RestoreBudget checks the removals (cumulative, never decreasing) and
// keeps a hold only with a history.
func TestBudgetRestoreRemovalsAndHold(t *testing.T) {
	entry := func(rev uint64, removed map[string]int) BudgetEntry {
		return BudgetEntry{Rev: rev, Since: budgetT0.Add(time.Duration(rev) * time.Minute), Items: map[string]int{"zones": 20}, Removed: removed}
	}
	good := BudgetState{Epoch: "ep", Held: budgetT0, Entries: []BudgetEntry{
		entry(1, nil), entry(2, map[string]int{"zones": 1, "records": 7, "future": 3}), entry(3, map[string]int{"zones": 2}),
	}}
	b, err := RestoreBudget(good)
	if err != nil {
		t.Fatal(err)
	}
	s := b.State()
	if !s.Held.Equal(budgetT0) || !maps.Equal(s.Entries[1].Removed, map[string]int{"zones": 1}) {
		t.Fatalf("restored %+v, want the hold and the keyed removals only", s)
	}
	for name, es := range map[string][]BudgetEntry{
		"decreasing": {entry(1, map[string]int{"zones": 3}), entry(2, map[string]int{"zones": 2})},
		"dropped":    {entry(1, map[string]int{"lists": 1}), entry(2, nil)},
		"negative":   {entry(1, map[string]int{"zones": -1})},
	} {
		if _, err := RestoreBudget(BudgetState{Epoch: "ep", Entries: es}); err == nil {
			t.Errorf("%s removals accepted", name)
		}
	}
	if b, err := RestoreBudget(BudgetState{Epoch: "ep", Held: budgetT0}); err != nil || !b.State().Held.IsZero() {
		t.Errorf("a hold without a history: %v %+v", err, b.State())
	}
}
