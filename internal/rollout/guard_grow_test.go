package rollout

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// lists returns a config whose string lists are given as name -> (count,
// size): count items of size bytes each. A count of -1 leaves the list out.
func lists(spec map[string][2]int) *edgeconfig.Config {
	c := edgeconfig.Empty()
	names := make([]string, 0, len(spec))
	for n := range spec {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, name := range names {
		n, size := spec[name][0], spec[name][1]
		if n < 0 {
			continue
		}
		l := edgeconfig.List{Name: name, Kind: edgeconfig.ListKindString, Items: []string{}}
		for i := range n {
			head := fmt.Sprintf("%s-%06d-", name, i)
			l.Items = append(l.Items, head+strings.Repeat("f", max(0, size-len(head))))
		}
		c.Lists = append(c.Lists, l)
	}
	return c
}

// zoneRecords returns a config with one zone of n records.
func zoneRecords(n int) *edgeconfig.Config {
	c := edgeconfig.Empty()
	z := edgeconfig.Zone{ID: "z1", Name: "example.com"}
	for i := range n {
		z.Records = append(z.Records, fmt.Sprintf("r%d.example.com. 300 IN A 192.0.2.%d", i, i%250+1))
	}
	c.Zones = []edgeconfig.Zone{z}
	return c
}

// managed returns a config with one managed ruleset of n rules.
func managed(id string, n int) *edgeconfig.Config {
	c := edgeconfig.Empty()
	rs := edgeconfig.ManagedRuleset{ID: id, Version: "1"}
	for i := range n {
		rs.Rules = append(rs.Rules, edgeconfig.ManagedRule{ID: fmt.Sprintf("m%d", i), Expression: "true", Action: "block", Paranoia: 1})
	}
	c.ManagedRulesets = []edgeconfig.ManagedRuleset{rs}
	return c
}

// F2: the default grow rule holds a doubling of a generated artifact (the
// Nov 18 2025 shape) on items or bytes, with ">=", above small floors, and
// never a routine small edit.
func TestCheckGrowDefaults(t *testing.T) {
	cases := []struct {
		name       string
		prev, next *edgeconfig.Config
		want       []hit
		msgs       []string
	}{
		{name: "1 -> 2 records", prev: zoneRecords(1), next: zoneRecords(2)},
		// A section's count is not measured: the release train batches the
		// writes of a whole rollout (replay R3c's setup: records 8 -> 65).
		{name: "8 -> 65 records (a section's count)", prev: zoneRecords(8), next: zoneRecords(65)},
		{name: "records double below the section byte floor", prev: zoneRecords(1000), next: zoneRecords(2000)},
		{name: "records double past the section byte floor", prev: zoneRecords(20000), next: zoneRecords(40000),
			want: []hit{{"zones", RuleGrow}, {"records", RuleGrow}, {"total", RuleGrow}}, msgs: []string{"", "records: 762.0 KiB -> 1.5 MiB (x2.01)"}},
		{name: "1 -> 2 list entries", prev: lists(map[string][2]int{"bot": {1, 64}}), next: lists(map[string][2]int{"bot": {2, 64}})},
		{name: "24 -> 48 list entries (below the item floor)",
			prev: lists(map[string][2]int{"bot": {24, 64}}), next: lists(map[string][2]int{"bot": {48, 64}})},
		{name: "25 -> 50 list entries (at the item floor)",
			prev: lists(map[string][2]int{"bot": {25, 64}}), next: lists(map[string][2]int{"bot": {50, 64}}),
			want: []hit{{"list_items/bot", RuleGrow}}, msgs: []string{"list bot: 25 -> 50 items (x2.00)"}},
		{name: "small list doubles 60 -> 120 rows of 64 B (replay R2b)",
			prev: lists(map[string][2]int{"bot": {60, 64}}), next: lists(map[string][2]int{"bot": {120, 64}}),
			want: []hit{{"list_items/bot", RuleGrow}},
			msgs: []string{"list bot: 60 -> 120 items (x2.00)"}},
		{name: "large list doubles 1,000 -> 2,000 rows of 600 B (replay R2b)",
			prev: lists(map[string][2]int{"bot": {1000, 600}}), next: lists(map[string][2]int{"bot": {2000, 600}}),
			// lists and total carry the list's name and framing, so they
			// measure x1.99: rows are what an exact doubling of rows doubles.
			want: []hit{{"list_items", RuleGrow}, {"list_items/bot", RuleGrow}},
			msgs: []string{"list_items: 585.9 KiB -> 1.1 MiB (x2.00)", "list bot: 585.9 KiB -> 1.1 MiB (x2.00), 1000 -> 2000 items (x2.00)"}},
		{name: "the same list doubling at 1,000 -> 1,999 rows", prev: lists(map[string][2]int{"bot": {1000, 600}}),
			next: lists(map[string][2]int{"bot": {1999, 600}})},
		{name: "a doubling short of x2 is not held", prev: lists(map[string][2]int{"bot": {60, 64}}), next: lists(map[string][2]int{"bot": {119, 64}})},
		{name: "exact byte doubling below the item floor",
			prev: lists(map[string][2]int{"big": {20, 2000}}), next: lists(map[string][2]int{"big": {40, 2000}}),
			want: []hit{{"list_items/big", RuleGrow}},
			msgs: []string{"list big: 39.1 KiB -> 78.1 KiB (x2.00)"}},
		{name: "byte doubling below the byte floor", prev: lists(map[string][2]int{"big": {10, 2000}}), next: lists(map[string][2]int{"big": {20, 2000}})},
		{name: "a first list of 600 KB is not held", prev: edgeconfig.Empty(), next: lists(map[string][2]int{"bot": {1000, 600}})},
		{name: "a first list of 1.1 MiB is held (new section)", prev: edgeconfig.Empty(), next: lists(map[string][2]int{"bot": {2000, 600}}),
			want: []hit{{"lists", RuleGrow}, {"list_items", RuleGrow}, {"total", RuleGrow}}, msgs: []string{"", "list_items: 0 B -> 1.1 MiB (new)"}},
		{name: "managed ruleset doubles", prev: managed("core", 60), next: managed("core", 120),
			want: []hit{{"managed_rules/core", RuleGrow}}, msgs: []string{"managed ruleset core: 60 -> 120 items (x2.00)"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			vs := Check(tc.prev, tc.next, Limits{})
			if got := hits(vs); !slices.Equal(got, tc.want) {
				t.Fatalf("violations = %v, want %v\n%v", got, tc.want, vs)
			}
			for j, m := range tc.msgs {
				if m != "" && vs[j].Message != m {
					t.Errorf("message[%d] = %q, want %q", j, vs[j].Message, m)
				}
			}
		})
	}
}

// F8: each generated artifact is measured on its own, so one list that
// doubles, is truncated or is emptied next to a larger one is held,
// while a list that disappears or appears is judged by its section only.
func TestCheckPerArtifact(t *testing.T) {
	both := func(small int) *edgeconfig.Config {
		return lists(map[string][2]int{"bot_small": {small, 64}, "bot_large": {1000, 600}})
	}
	cases := []struct {
		name       string
		prev, next *edgeconfig.Config
		limits     Limits
		want       []hit
		msgs       []string
	}{
		{name: "doubling next to a larger list (replay R2c)", prev: both(60), next: both(120),
			want: []hit{{"list_items/bot_small", RuleGrow}}, msgs: []string{"list bot_small: 60 -> 120 items (x2.00)"}},
		{name: "truncation next to a larger list", prev: both(60), next: both(12),
			want: []hit{{"list_items/bot_small", RuleShrink}}, msgs: []string{"list bot_small: 60 -> 12 (-80%)"}},
		{name: "emptied next to a larger list", prev: both(60), next: both(0),
			want: []hit{{"list_items/bot_small", RuleEmptied}}, msgs: []string{"list bot_small: 60 -> 0 (emptied)"}},
		{name: "small changes pass", prev: both(60), next: both(70)},
		{name: "a list that disappears is its section's case", prev: both(60), next: both(-1)},
		{name: "a new list is not a doubling", prev: both(-1), next: both(60)},
		{name: "strict section limits alone do not see it", prev: both(60), next: both(120),
			limits: Limits{MaxGrowFactor: 1.5, MinGrowBytes: -1, MinArtifactItems: -1, MinArtifactBytes: 1 << 30}},
		{name: "row measure disabled: bytes only", prev: both(60), next: both(120), limits: Limits{MinArtifactItems: -1}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			vs := Check(tc.prev, tc.next, tc.limits)
			if got := hits(vs); !slices.Equal(got, tc.want) {
				t.Fatalf("violations = %v, want %v\n%v", got, tc.want, vs)
			}
			for j, m := range tc.msgs {
				if vs[j].Message != m || vs[j].Artifact != "bot_small" {
					t.Errorf("violation[%d] = %+v, want message %q for bot_small", j, vs[j], m)
				}
			}
		})
	}
}

// Per-artifact violations are capped: the first maxArtifactViolations, by
// section and name, and one more that counts the rest.
func TestCheckArtifactMessageCap(t *testing.T) {
	prev, next := map[string][2]int{}, map[string][2]int{}
	const n = 30
	for i := range n {
		name := fmt.Sprintf("feed%02d", i)
		prev[name], next[name] = [2]int{60, 16}, [2]int{120, 16}
	}
	vs := Check(lists(prev), lists(next), Limits{})
	var arts []Violation
	for _, v := range vs {
		if v.Section == "list_items" && (v.Artifact != "" || strings.HasPrefix(v.Message, "and ")) {
			arts = append(arts, v)
		}
	}
	if len(arts) != maxArtifactViolations+1 {
		t.Fatalf("%d artifact violations, want %d listed and a summary:\n%v", len(arts), maxArtifactViolations, vs)
	}
	for i, v := range arts[:maxArtifactViolations] {
		if want := fmt.Sprintf("feed%02d", i); v.Artifact != want || v.Rule != RuleGrow {
			t.Errorf("violation %d = %+v, want a grow of %s", i, v, want)
		}
	}
	sum := arts[maxArtifactViolations]
	if sum.Artifact != "" || sum.Rule != RuleGrow || sum.Message != "and 10 more artifact violation(s) not listed, from list feed20 on" {
		t.Errorf("summary = %+v", sum)
	}
	if len(vs) > maxHeld {
		t.Errorf("%d violations, more than the controller keeps (%d)", len(vs), maxHeld)
	}
}

// Exempting a section exempts its artifacts.
func TestCheckArtifactExempt(t *testing.T) {
	prev, next := lists(map[string][2]int{"bot": {60, 64}}), lists(map[string][2]int{"bot": {120, 64}})
	if vs := Check(prev, next, Limits{Exempt: []string{"list_items"}}); len(vs) != 0 {
		t.Fatalf("violations %v, want none (list_items exempt)", vs)
	}
}

// The guard's worst case is bounded by the store's limits: 1,000 lists
// (model.MaxLists) that all double are judged and reported within the cap.
func TestCheckManyArtifactsBounded(t *testing.T) {
	prev, next := map[string][2]int{}, map[string][2]int{}
	for i := range 1000 {
		name := fmt.Sprintf("l%04d", i)
		prev[name], next[name] = [2]int{50, 8}, [2]int{100, 8}
	}
	vs := Check(lists(prev), lists(next), Limits{})
	if len(vs) > maxHeld {
		t.Fatalf("%d violations, more than %d", len(vs), maxHeld)
	}
	if last := vs[len(vs)-1]; last.Message != "and 980 more artifact violation(s) not listed, from list l0020 on" {
		t.Errorf("summary = %+v", last)
	}
}
