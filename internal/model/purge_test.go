package model

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

var purgeNow = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

func TestPurgeStateValidate(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*PurgeState)
		want   []string
	}{
		{"valid", func(*PurgeState) {}, nil},
		{"no purges", func(p *PurgeState) { p.Purges = nil }, nil},
		{"id mismatch", func(p *PurgeState) { p.ID = "zn_2" }, []string{"zone_id"}},
		{"no zone", func(p *PurgeState) { p.ZoneID = "" }, []string{"zone_id"}},
		{"bad kind", func(p *PurgeState) { p.Purges[0].Kind = "everything" }, []string{"purges[0].kind"}},
		{"no values", func(p *PurgeState) { p.Purges[0].Values = nil }, []string{"purges[0].values"}},
		{"too many values", func(p *PurgeState) { p.Purges[0].Values = make([]string, MaxPurgeValues+1) }, []string{"purges[0].values"}},
		{"no time", func(p *PurgeState) { p.Purges[1].At = time.Time{} }, []string{"purges[1].at"}},
		{"too many purges", func(p *PurgeState) {
			p.Purges = slices.Repeat(p.Purges[:1], MaxPurgesPerZone+1)
		}, []string{"purges"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := PurgeState{Meta: Meta{ID: "zn_1"}, ZoneID: "zn_1", Purges: []Purge{
				{Kind: PurgeURL, Values: []string{"example.com/a"}, At: purgeNow},
				{Kind: PurgeTag, Values: []string{"t"}, At: purgeNow},
			}}
			tc.mutate(&p)
			checkFields(t, p.Validate(), tc.want...)
		})
	}
}

func TestPurgeStatePrunedAge(t *testing.T) {
	old := purgeNow.Add(-PurgeRetention - time.Minute)
	recent := purgeNow.Add(-time.Hour)
	p := &PurgeState{Meta: Meta{ID: "zn_1"}, ZoneID: "zn_1", Purges: []Purge{
		{Kind: PurgeTag, Values: []string{"recent"}, At: recent},
		{Kind: PurgeTag, Values: []string{"old"}, At: old},
		{Kind: PurgeTag, Values: []string{"edge"}, At: purgeNow.Add(-PurgeRetention)},
	}}
	got := p.Pruned(purgeNow)
	if !got.PurgedBefore.Equal(old) {
		t.Errorf("PurgedBefore = %v, want the dropped purge's time %v", got.PurgedBefore, old)
	}
	var tags []string
	for _, pg := range got.Purges {
		tags = append(tags, pg.Values[0])
	}
	if !slices.Equal(tags, []string{"edge", "recent"}) {
		t.Errorf("kept %q, want oldest first [edge recent]", tags)
	}
	if len(p.Purges) != 3 || p.Purges[0].Values[0] != "recent" || !p.PurgedBefore.IsZero() {
		t.Error("Pruned modified its receiver")
	}
	got.Purges[0].Values[0] = "changed"
	if p.Purges[2].Values[0] != "edge" {
		t.Error("Pruned shares value slices with its receiver")
	}
}

func TestPurgeStatePrunedWatermark(t *testing.T) {
	// Purges at or before the watermark are redundant; the watermark never
	// moves backwards.
	mark := purgeNow.Add(-time.Hour)
	p := &PurgeState{ZoneID: "zn_1", PurgedBefore: mark, Purges: []Purge{
		{Kind: PurgeHost, Values: []string{"a.example.com"}, At: mark.Add(-time.Minute)},
		{Kind: PurgeHost, Values: []string{"b.example.com"}, At: mark},
		{Kind: PurgeHost, Values: []string{"c.example.com"}, At: mark.Add(time.Minute)},
	}}
	got := p.Pruned(purgeNow)
	if !got.PurgedBefore.Equal(mark) || len(got.Purges) != 1 || got.Purges[0].Values[0] != "c.example.com" {
		t.Errorf("got %+v", got)
	}
}

func TestPurgeStatePrunedCounts(t *testing.T) {
	at := func(i int) time.Time { return purgeNow.Add(-time.Hour + time.Duration(i)*time.Second) }
	// Record count: the oldest purges beyond the limit are folded.
	p := &PurgeState{ZoneID: "zn_1"}
	for i := range MaxPurgesPerZone + 5 {
		p.Purges = append(p.Purges, Purge{Kind: PurgeTag, Values: []string{fmt.Sprint(i)}, At: at(i)})
	}
	got := p.Pruned(purgeNow)
	if len(got.Purges) != MaxPurgesPerZone || !got.PurgedBefore.Equal(at(4)) || got.Purges[0].Values[0] != "5" {
		t.Errorf("records: kept %d, watermark %v, first %v", len(got.Purges), got.PurgedBefore, got.Purges[0].Values)
	}
	// Value count.
	p = &PurgeState{ZoneID: "zn_1"}
	for i := range MaxPurgeValuesPerZone/MaxPurgeValues + 1 {
		p.Purges = append(p.Purges, Purge{Kind: PurgeTag, Values: make([]string, MaxPurgeValues), At: at(i)})
	}
	got = p.Pruned(purgeNow)
	if n := len(got.Purges); n != MaxPurgeValuesPerZone/MaxPurgeValues || !got.PurgedBefore.Equal(at(0)) {
		t.Errorf("values: kept %d purges, watermark %v", n, got.PurgedBefore)
	}
	// Bytes.
	p = &PurgeState{ZoneID: "zn_1"}
	big := strings.Repeat("x", MaxPurgeURLLen)
	perPurge := MaxPurgeValues * len(big)
	n := MaxPurgeBytesPerZone/perPurge + 2
	for i := range n {
		p.Purges = append(p.Purges, Purge{Kind: PurgeURL, Values: slices.Repeat([]string{big}, MaxPurgeValues), At: at(i)})
	}
	got = p.Pruned(purgeNow)
	size := 0
	for _, pg := range got.Purges {
		for _, v := range pg.Values {
			size += len(v)
		}
	}
	if size > MaxPurgeBytesPerZone || len(got.Purges) == 0 || got.PurgedBefore.Before(at(0)) {
		t.Errorf("bytes: kept %d bytes in %d purges, watermark %v", size, len(got.Purges), got.PurgedBefore)
	}
}

// encodedPurgeBytes is the size of the purges as the snapshot encodes them.
func encodedPurgeBytes(t *testing.T, purges []Purge) int {
	t.Helper()
	b, err := json.Marshal(purges)
	if err != nil {
		t.Fatal(err)
	}
	return len(b)
}

// TestPurgeStatePrunedEncodedBytes: the per-zone byte bound applies to the
// purges as encoded in the snapshot, not to the raw values: encoding/json
// escapes '&', '<' and '>' as six bytes, and each purge record has its own
// overhead.
func TestPurgeStatePrunedEncodedBytes(t *testing.T) {
	at := func(i int) time.Time { return purgeNow.Add(-time.Hour + time.Duration(i)*time.Second) }
	p := &PurgeState{ZoneID: "zn_1"}
	amp := "example.com/?" + strings.Repeat("&", MaxPurgeURLLen-len("example.com/?"))
	for i := range MaxPurgeBytesPerZone/(MaxPurgeValues*len(amp)) + 1 {
		p.Purges = append(p.Purges, Purge{Kind: PurgeURL, Values: slices.Repeat([]string{amp}, MaxPurgeValues), At: at(i)})
	}
	got := p.Pruned(purgeNow)
	if n := encodedPurgeBytes(t, got.Purges); n > MaxPurgeBytesPerZone || len(got.Purges) == 0 {
		t.Errorf("kept %d purges encoding to %d bytes; the limit is %d", len(got.Purges), n, MaxPurgeBytesPerZone)
	}
	// Many tiny purges: the record overhead counts.
	p = &PurgeState{ZoneID: "zn_1"}
	for i := range MaxPurgesPerZone {
		p.Purges = append(p.Purges, Purge{Kind: PurgeTag, Values: []string{"t"}, At: at(i)})
	}
	if n := encodedPurgeBytes(t, p.Purges); PurgeBytes(p.Purges) < n {
		t.Errorf("PurgeBytes = %d, below the encoded size %d", PurgeBytes(p.Purges), n)
	}
	for _, s := range []string{"", "a", `a"b\c`, "<&>", " ", "café", "\xff", "\x01\n"} {
		b, _ := json.Marshal(s)
		if got := jsonStringLen(s); got < len(b) {
			t.Errorf("jsonStringLen(%q) = %d < %d", s, got, len(b))
		}
	}
}

// TestPrunePurgeStatesGlobalBudget: the purges of all zones together are
// bounded, so the snapshot stays far below edgeconfig.MaxEncodedSize
// however many zones purge. The oldest purges platform-wide fold into
// their zones' watermarks first.
func TestPrunePurgeStatesGlobalBudget(t *testing.T) {
	budget := PurgeBudget{MaxBytes: 64 << 10, MaxValues: 3000}
	var states []*PurgeState
	for z := range 20 {
		id := fmt.Sprintf("zn_%02d", z)
		ps := &PurgeState{Meta: Meta{ID: id}, ZoneID: id}
		for i := range 10 {
			vals := make([]string, 20)
			for k := range vals {
				vals[k] = fmt.Sprintf("www.example%d.com/%d/%d/%s", z, i, k, strings.Repeat("p", 20))
			}
			// Zone z's purge i is at step 20*i+z: the zones' purges interleave.
			ps.Purges = append(ps.Purges, Purge{Kind: PurgeURL, Values: vals, At: purgeNow.Add(-time.Hour + time.Duration(20*i+z)*time.Second)})
		}
		states = append(states, ps)
	}
	states = append(states, nil)
	before := 0
	for _, ps := range states[:20] {
		before += PurgeBytes(ps.Purges)
	}
	if before <= budget.MaxBytes {
		t.Fatalf("fixture too small: %d bytes", before)
	}
	out, changed := PrunePurgeStates(states, purgeNow, budget)
	if len(out) != len(states) || len(changed) != len(states) || out[20] != nil || changed[20] {
		t.Fatalf("shape: %d %d", len(out), len(changed))
	}
	total, values := 0, 0
	var newestFolded, oldestKept time.Time
	for i, ps := range out[:20] {
		total += PurgeBytes(ps.Purges)
		for _, pg := range ps.Purges {
			values += len(pg.Values)
			if oldestKept.IsZero() || pg.At.Before(oldestKept) {
				oldestKept = pg.At
			}
		}
		if ps.PurgedBefore.After(newestFolded) {
			newestFolded = ps.PurgedBefore
		}
		if changed[i] != !ps.PurgedBefore.IsZero() {
			t.Errorf("zone %d: changed %v, watermark %v", i, changed[i], ps.PurgedBefore)
		}
		if states[i].PurgedBefore.IsZero() != true || len(states[i].Purges) != 10 {
			t.Fatal("the input was modified")
		}
	}
	if total > budget.MaxBytes || values > budget.MaxValues {
		t.Errorf("kept %d bytes and %d values; the budget is %d and %d", total, values, budget.MaxBytes, budget.MaxValues)
	}
	if total < budget.MaxBytes/2 {
		t.Errorf("kept only %d bytes; folding should stop at the budget", total)
	}
	// Only the oldest purges were folded.
	if !oldestKept.After(newestFolded) {
		t.Errorf("kept a purge at %v but folded one at %v", oldestKept, newestFolded)
	}
	// Deterministic whatever the input order.
	rev := slices.Clone(states)
	slices.Reverse(rev)
	out2, _ := PrunePurgeStates(rev, purgeNow, budget)
	for i := range out {
		j := len(out) - 1 - i
		if out[i] == nil {
			continue
		}
		if !out[i].PurgedBefore.Equal(out2[j].PurgedBefore) || len(out[i].Purges) != len(out2[j].Purges) {
			t.Errorf("zone %d differs with the input reversed", i)
		}
	}
	// Within the budget nothing changes beyond Pruned.
	_, changed = PrunePurgeStates(states, purgeNow, PurgeBudget{MaxBytes: 1 << 30, MaxValues: 1 << 30})
	if slices.Contains(changed, true) {
		t.Error("a state within the budget was folded")
	}
	if d := DefaultPurgeBudget(); d.MaxBytes <= MaxPurgeBytesPerZone || d.MaxValues < MaxPurgeValuesPerZone {
		t.Errorf("default budget %+v", d)
	}
}
