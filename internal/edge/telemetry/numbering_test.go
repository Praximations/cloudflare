package telemetry

import (
	"encoding/json"
	"regexp"
	"slices"
	"sync"
	"testing"
	"time"
)

// Rotate numbers the summaries of a collector 1, 2, … under one random
// boot; Reset uses up a number (its interval is discarded, so a receiver
// must see it missing); a snapshot carries neither; every collector has
// its own boot. The numbering travels in the summary's JSON.
func TestRotateNumbersSummaries(t *testing.T) {
	clk := newClock()
	c, _ := newTestCollector(t, Options{Now: clk.Now})
	if !regexp.MustCompile(`^[0-9a-f]{16}$`).MatchString(c.Boot()) {
		t.Fatalf("boot %q, want 16 hex digits", c.Boot())
	}
	var got []uint64
	for range 3 {
		clk.Advance(time.Second)
		s := c.Rotate()
		if s.Boot != c.Boot() || s.Final {
			t.Fatalf("summary %d: boot %q (collector %q), final %v", s.Seq, s.Boot, c.Boot(), s.Final)
		}
		got = append(got, s.Seq)
	}
	c.Reset()
	got = append(got, c.Rotate().Seq)
	if want := []uint64{1, 2, 3, 5}; !slices.Equal(got, want) {
		t.Fatalf("numbers %v, want %v (Reset uses number 4)", got, want)
	}
	if s := c.Summary(); s.Boot != "" || s.Seq != 0 {
		t.Fatalf("snapshot numbered: boot %q seq %d", s.Boot, s.Seq)
	}
	b, err := json.Marshal(c.Rotate())
	if err != nil {
		t.Fatal(err)
	}
	var wire map[string]any
	if err := json.Unmarshal(b, &wire); err != nil {
		t.Fatal(err)
	}
	if wire["boot"] != c.Boot() || wire["seq"] != float64(6) {
		t.Fatalf("encoding %s lacks boot %q and seq 6", b, c.Boot())
	}
	if _, ok := wire["final"]; ok {
		t.Fatalf("encoding %s carries final although not set", b)
	}
	var nilc *Collector
	if s := nilc.Rotate(); s.Seq != 0 || s.Boot != "" || nilc.Boot() != "" {
		t.Fatalf("nil collector numbered: %+v", s)
	}
	other, _ := newTestCollector(t, Options{})
	if other.Boot() == c.Boot() {
		t.Fatalf("two collectors share boot %q", c.Boot())
	}
}

// Concurrent Rotates number intervals in the order they end: a higher
// number never has an earlier Start, and no number repeats or is skipped.
func TestRotateNumbersInOrderUnderConcurrency(t *testing.T) {
	clk := newClock()
	c, _ := newTestCollector(t, Options{Now: func() time.Time { clk.Advance(time.Millisecond); return clk.Now() }})
	var mu sync.Mutex
	var sums []Summary
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 50 {
				s := c.Rotate()
				mu.Lock()
				sums = append(sums, s)
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	slices.SortFunc(sums, func(a, b Summary) int { return int(a.Seq) - int(b.Seq) })
	for i, s := range sums {
		if s.Seq != uint64(i+1) {
			t.Fatalf("summary %d has number %d", i+1, s.Seq)
		}
		if i > 0 && s.Start.Before(sums[i-1].End) {
			t.Fatalf("summary %d starts %v, before summary %d ends %v", s.Seq, s.Start, sums[i-1].Seq, sums[i-1].End)
		}
	}
}
