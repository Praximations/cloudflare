package model

import (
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
