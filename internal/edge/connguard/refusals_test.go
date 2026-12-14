package connguard

import (
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)

func at(s float64) time.Time { return t0.Add(time.Duration(s * float64(time.Second))) }

func TestRefusalsRaiseAndClear(t *testing.T) {
	var r Refusals
	if r.Limited(at(0)) {
		t.Fatal("limited before any refusal")
	}
	// A refusal every second: not limited until a full minute of them.
	for s := 0; s < 60; s++ {
		r.Refuse(at(float64(s)))
		if r.Limited(at(float64(s))) {
			t.Fatalf("limited after %d s of refusals", s)
		}
	}
	r.Refuse(at(60))
	if !r.Limited(at(60)) {
		t.Fatal("not limited after refusals in each second of a minute")
	}
	// Then quiet: it stays raised for a minute, then clears.
	if !r.Limited(at(119.5)) {
		t.Fatal("cleared before a minute without refusals")
	}
	if r.Limited(at(120)) {
		t.Fatal("still limited a minute after the last refusal")
	}
	// A refusal 30 s into a quiet minute keeps it raised.
	r = Refusals{}
	for s := 0; s <= 60; s++ {
		r.Refuse(at(float64(s)))
	}
	r.Refuse(at(90))
	if !r.Limited(at(140)) {
		t.Fatal("cleared although a refusal came within the last minute")
	}
	if r.Limited(at(150)) {
		t.Fatal("not cleared a minute after the last refusal")
	}
}

func TestRefusalsGapRestartsTheRun(t *testing.T) {
	var r Refusals
	for s := 0; s < 40; s++ {
		r.Refuse(at(float64(s)))
	}
	// 2.5 s without a refusal: the run starts again.
	for s := 41.5; s < 100; s++ {
		r.Refuse(at(s))
		if want := s-41.5 >= LimitedAfter.Seconds(); r.Limited(at(s)) != want {
			t.Fatalf("at %.1f s: limited %v, want %v (the run restarted at 41.5 s)", s, !want, want)
		}
	}
	// Refusals 2 s apart are continuous.
	r = Refusals{}
	for s := 0; s <= 60; s += 2 {
		r.Refuse(at(float64(s)))
	}
	if !r.Limited(at(60)) {
		t.Fatal("refusals 2 s apart for a minute did not count as continuous")
	}
}

func TestRefusalsWaitCountsThroughout(t *testing.T) {
	var r Refusals
	r.BeginWait(at(0))
	if r.Limited(at(59)) {
		t.Fatal("limited 59 s into a wait")
	}
	if !r.Limited(at(61)) {
		t.Fatal("not limited 61 s into a wait")
	}
	r.EndWait(at(70))
	if !r.Limited(at(129)) {
		t.Fatal("cleared within a minute of the end of the wait")
	}
	if r.Limited(at(131)) {
		t.Fatal("not cleared a minute after the end of the wait")
	}
	r.EndWait(at(200)) // unmatched: ignored
	if r.Limited(at(200)) {
		t.Fatal("an unmatched EndWait raised the alarm")
	}
}

func TestRefusalsToleratesClockGoingBack(t *testing.T) {
	var r Refusals
	for s := 0; s <= 60; s++ {
		r.Refuse(at(float64(s)))
	}
	r.Refuse(at(30)) // the clock stepped back
	if !r.Limited(at(30)) || !r.Limited(at(61)) {
		t.Fatal("a clock step back cleared the alarm")
	}
}

func TestLimiterLimitedUsesItsClock(t *testing.T) {
	now := t0
	l := NewLimiter(Options{MaxConns: -1, MaxPerKey: 1, Now: func() time.Time { return now }})
	inner := newFakeListener(false)
	ln := l.Listener("http", inner)
	inner.push(newFakeConn("192.0.2.1:1"))
	keep := acceptN(t, ln, 1)[0]
	defer keep.Close()
	for s := 0; s <= 60; s++ {
		now = at(float64(s))
		inner.push(newFakeConn("192.0.2.1:2"))
		if _, err := ln.Accept(); err == nil {
			t.Fatal("a connection over the per-IP cap was accepted")
		}
	}
	if !l.Limited("http", now) {
		t.Fatal("http not limited after a minute of per-IP refusals")
	}
	if l.Limited("https", now) {
		t.Fatal("a listener without refusals is limited")
	}
	if l.Limited("http", now.Add(LimitedClear)) {
		t.Fatal("http still limited a minute after its last refusal")
	}
}
