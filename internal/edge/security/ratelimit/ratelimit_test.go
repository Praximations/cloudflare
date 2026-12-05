package ratelimit

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

var t0 = time.Unix(1_700_000_000, 0) // aligned to a 10s window

func key(s string) Key {
	b := NewKeyBuilder()
	b.Add(s)
	return b.Sum()
}

func mkTable(t *testing.T, o Options, c Config) (*Registry, *Table) {
	t.Helper()
	reg := NewRegistry(o)
	tb, ok := reg.Acquire(reg.NextGen(), "t", c)
	if !ok {
		t.Fatal("Acquire failed")
	}
	return reg, tb
}

func TestKeyBuilder(t *testing.T) {
	build := func(parts ...*string) Key {
		b := NewKeyBuilder()
		for _, p := range parts {
			if p == nil {
				b.AddUnknown()
			} else {
				b.Add(*p)
			}
		}
		return b.Sum()
	}
	s := func(v string) *string { return &v }
	keys := map[string]Key{
		"a,b":       build(s("a"), s("b")),
		"ab,":       build(s("ab"), s("")),
		"a":         build(s("a")),
		"unknown":   build(nil),
		"empty":     build(s("")),
		"unknown,a": build(nil, s("a")),
		"a,unknown": build(s("a"), nil),
		"none":      build(),
	}
	seen := map[Key]string{}
	for name, k := range keys {
		if prev, dup := seen[k]; dup {
			t.Errorf("keys %q and %q collide", name, prev)
		}
		seen[k] = name
	}
	if build(s("a"), s("b")) != keys["a,b"] {
		t.Error("key is not deterministic")
	}
}

func TestSlidingWindow(t *testing.T) {
	_, tb := mkTable(t, Options{}, Config{Period: 10 * time.Second, Requests: 10})
	k := key("1.2.3.4")
	for i := 0; i < 10; i++ {
		if r := tb.Hit(k, t0.Add(time.Duration(i)*100*time.Millisecond)); r.Limited || !r.Tracked {
			t.Fatalf("hit %d limited: %+v", i, r)
		}
	}
	r := tb.Hit(k, t0.Add(time.Second))
	if !r.Limited {
		t.Fatalf("11th hit in the window not limited: %+v", r)
	}
	// Without a timeout the key is free again once the window allows: the
	// 10 requests of window 0 weigh 10*(1-0.5)=5 at the middle of window 1.
	r = tb.Hit(k, t0.Add(15*time.Second))
	if r.Limited {
		t.Fatalf("hit at 15s limited: %+v", r)
	}
	if r.Count != 6 {
		t.Errorf("estimate at 15s = %v, want 6 (5 weighted + this one)", r.Count)
	}
	// Other keys are independent.
	if r := tb.Hit(key("other"), t0.Add(time.Second)); r.Limited {
		t.Error("another key is limited")
	}
	// Two windows later everything has slid out.
	for i := 0; i < 10; i++ {
		if r := tb.Hit(k, t0.Add(40*time.Second)); r.Limited {
			t.Fatalf("hit %d after two windows limited", i)
		}
	}
}

func TestRetryAfterWithoutTimeout(t *testing.T) {
	tests := []struct {
		name      string
		prev, cur int     // requests sent in window 0 and window 1
		at        float64 // seconds into window 1 of the limited hit
		want      time.Duration
	}{
		// 10 previous, 0 current: est(t)=10*(1-t/10) must drop to 9 -> t=1s.
		{"previous window slides out", 10, 0, 0.5, 500 * time.Millisecond},
		// 0 previous, 10 current: wait for the next window and then until
		// 10*(1-u/10) <= 9 -> u=1s: 10s - 2s + 1s = 9s.
		{"current window full", 0, 10, 2, 9 * time.Second},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, tb := mkTable(t, Options{}, Config{Period: 10 * time.Second, Requests: 10})
			k := key("k")
			for i := 0; i < tc.prev; i++ {
				tb.Hit(k, t0.Add(9*time.Second))
			}
			for i := 0; i < tc.cur; i++ {
				tb.Hit(k, t0.Add(10*time.Second))
			}
			at := t0.Add(10*time.Second + time.Duration(tc.at*float64(time.Second)))
			r := tb.Hit(k, at)
			if !r.Limited {
				t.Fatalf("not limited: %+v", r)
			}
			if d := r.RetryAfter - tc.want; d < -time.Millisecond || d > time.Millisecond {
				t.Errorf("RetryAfter = %v, want %v", r.RetryAfter, tc.want)
			}
			// Just after RetryAfter one request fits again.
			if r2 := tb.Hit(k, at.Add(r.RetryAfter+time.Millisecond)); r2.Limited {
				t.Errorf("still limited after RetryAfter: %+v", r2)
			}
		})
	}
}

func TestMitigationTimeout(t *testing.T) {
	_, tb := mkTable(t, Options{}, Config{Period: time.Second, Requests: 2, Timeout: time.Minute})
	k := key("k")
	tb.Hit(k, t0)
	tb.Hit(k, t0)
	r := tb.Hit(k, t0.Add(100*time.Millisecond))
	if !r.Limited || r.RetryAfter != time.Minute {
		t.Fatalf("third hit: %+v, want limited for 1m", r)
	}
	// Mitigated after the window rolled over, until the timeout.
	r = tb.Hit(k, t0.Add(30*time.Second))
	if !r.Limited || r.RetryAfter != time.Minute-30*time.Second+100*time.Millisecond {
		t.Fatalf("hit at 30s: %+v", r)
	}
	if got := RetryAfterSeconds(r.RetryAfter); got != 31 {
		t.Errorf("RetryAfterSeconds(%v) = %d, want 31", r.RetryAfter, got)
	}
	r = tb.Hit(k, t0.Add(time.Minute+200*time.Millisecond))
	if r.Limited {
		t.Fatalf("hit after the timeout: %+v", r)
	}
}

func TestRetryAfterSeconds(t *testing.T) {
	for d, want := range map[time.Duration]int64{0: 1, time.Millisecond: 1, time.Second: 1, 1001 * time.Millisecond: 2, time.Minute: 60} {
		if got := RetryAfterSeconds(d); got != want {
			t.Errorf("RetryAfterSeconds(%v) = %d, want %d", d, got, want)
		}
	}
}

func TestEvictionLRU(t *testing.T) {
	reg, tb := mkTable(t, Options{MaxKeys: nShards}, Config{Period: time.Minute, Requests: 1})
	// One key per shard fits; find two keys in the same shard.
	var a, b Key
	found := false
	for i := 0; i < 1000 && !found; i++ {
		a = key(fmt.Sprint("a", i))
		for j := 0; j < 1000; j++ {
			b = key(fmt.Sprint("b", j))
			if a[0]%nShards == b[0]%nShards {
				found = true
				break
			}
		}
	}
	if !found {
		t.Fatal("no shard collision found")
	}
	if r := tb.Hit(a, t0); r.Limited {
		t.Fatal("first hit of a limited")
	}
	if r := tb.Hit(a, t0); !r.Limited {
		t.Fatal("second hit of a not limited")
	}
	// b evicts a (the shard holds one key): a starts afresh.
	if r := tb.Hit(b, t0); r.Limited || !r.Tracked {
		t.Fatalf("hit of b: %+v", r)
	}
	if r := tb.Hit(a, t0); r.Limited {
		t.Fatalf("a still limited after eviction: %+v", r)
	}
	if s := reg.Stats(); s.Evictions != 2 || s.Keys != 1 {
		t.Errorf("stats = %+v, want 2 evictions and 1 key", s)
	}
}

func TestEvictionKeepsRecentlyUsed(t *testing.T) {
	_, tb := mkTable(t, Options{MaxKeys: 3 * nShards}, Config{Period: time.Minute, Requests: 1})
	// Collect four keys of shard 0.
	var ks []Key
	for i := 0; len(ks) < 4; i++ {
		if k := key(fmt.Sprint(i)); k[0]%nShards == 0 {
			ks = append(ks, k)
		}
	}
	for _, k := range ks[:3] {
		tb.Hit(k, t0)
	}
	tb.Hit(ks[0], t0) // ks[0] is now the most recently used; ks[1] the least
	tb.Hit(ks[3], t0) // evicts ks[1]
	if r := tb.Hit(ks[0], t0); !r.Limited {
		t.Error("most recently used key was evicted")
	}
	if r := tb.Hit(ks[1], t0); r.Limited {
		t.Error("least recently used key was not evicted")
	}
}

func TestFullRegistryEvictsFromTheLargestTable(t *testing.T) {
	// Was TestGlobalCapFailsOpen: a full registry used to leave a table
	// with nothing of its own to evict untracked (fail open).
	reg := NewRegistry(Options{MaxKeys: 1000, MaxTotalKeys: 2})
	gen := reg.NextGen()
	a, _ := reg.Acquire(gen, "a", Config{Period: time.Minute, Requests: 1})
	b, _ := reg.Acquire(gen, "b", Config{Period: time.Minute, Requests: 1})
	a.Hit(key("1"), t0)
	a.Hit(key("2"), t0)
	// The registry is full; b is under its share and takes a's least
	// recently used key.
	if r := b.Hit(key("x"), t0); r.Limited || !r.Tracked {
		t.Fatalf("first hit of b on a full registry: %+v", r)
	}
	if r := b.Hit(key("x"), t0); !r.Limited {
		t.Fatalf("second hit of b not limited: %+v", r)
	}
	if s := reg.Stats(); s.Untracked != 0 || s.Keys != 2 || a.Len() != 1 || b.Len() != 1 {
		t.Errorf("stats = %+v, a %d keys, b %d keys", s, a.Len(), b.Len())
	}
	// a holds its share: a new key of a evicts a's own key, wherever it is.
	if r := a.Hit(key("3"), t0); !r.Tracked {
		t.Error("a could not evict its own key")
	}
	if s := reg.Stats(); s.Keys != 2 || a.Len() != 1 || b.Len() != 1 {
		t.Errorf("stats = %+v, a %d keys, b %d keys", s, a.Len(), b.Len())
	}
}

func TestNoCrossTableFailOpen(t *testing.T) {
	// One tenant floods three tables with distinct keys; another tenant's
	// sparse table must still track and limit its keys.
	reg := NewRegistry(Options{MaxKeys: 800, MaxTotalKeys: 1600})
	gen := reg.NextGen()
	var flood []*Table
	for i := range 3 {
		tb, _ := reg.Acquire(gen, fmt.Sprint("flood", i), Config{Period: time.Minute, Requests: 1000})
		flood = append(flood, tb)
	}
	victim, _ := reg.Acquire(gen, "victim", Config{Period: time.Minute, Requests: 2})
	for i := range 3000 {
		for _, tb := range flood {
			tb.Hit(key(fmt.Sprint(i)), t0)
		}
	}
	var got []bool
	for range 6 {
		r := victim.Hit(key("198.51.100.7"), t0)
		got = append(got, r.Limited)
	}
	if fmt.Sprint(got) != "[false false true true true true]" {
		t.Errorf("victim limited = %v", got)
	}
	// The flood keeps churning without evicting the victim's key.
	for i := 3000; i < 6000; i++ {
		flood[i%3].Hit(key(fmt.Sprint(i)), t0)
	}
	if r := victim.Hit(key("198.51.100.7"), t0); !r.Limited {
		t.Errorf("victim key lost under churn: %+v", r)
	}
	if s := reg.Stats(); s.Untracked != 0 || s.Keys > 1600 {
		t.Errorf("stats = %+v", s)
	}
}

func TestIdleKeysExpire(t *testing.T) {
	reg, tb := mkTable(t, Options{MaxKeys: 1000}, Config{Period: time.Second, Requests: 1, Timeout: time.Hour})
	var shard0 []Key
	for i := 0; len(shard0) < 6; i++ {
		if k := key(fmt.Sprint(i)); k[0]%nShards == 0 {
			shard0 = append(shard0, k)
		}
	}
	for _, k := range shard0[:4] {
		tb.Hit(k, t0)
	}
	tb.Hit(shard0[0], t0) // mitigated for an hour
	// Two periods later the other keys are idle (both windows slid out):
	// a new key reclaims them.
	tb.Hit(shard0[4], t0.Add(3*time.Second))
	tb.Hit(shard0[5], t0.Add(3*time.Second))
	if n := tb.Len(); n != 3 {
		t.Errorf("Len = %d, want 3 (the mitigated key and the two new ones)", n)
	}
	if r := tb.Hit(shard0[0], t0.Add(4*time.Second)); !r.Limited {
		t.Errorf("mitigated key expired: %+v", r)
	}
	if s := reg.Stats(); s.Expired != 3 || s.Keys != 3 {
		t.Errorf("stats = %+v", s)
	}
}

func TestConcurrentTablesAtTheCap(t *testing.T) {
	reg := NewRegistry(Options{MaxKeys: 400, MaxTotalKeys: 600})
	gen := reg.NextGen()
	var tables []*Table
	for i := range 4 {
		tb, _ := reg.Acquire(gen, fmt.Sprint(i), Config{Period: time.Minute, Requests: 5})
		tables = append(tables, tb)
	}
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 2000 {
				tables[(g+i)%4].Hit(key(fmt.Sprint(g, "-", i)), t0)
				if i%100 == 0 && g == 0 {
					reg.Prune(reg.NextGen() - 1) // concurrent builds
					for j, tb := range tables {
						reg.Acquire(reg.NextGen(), fmt.Sprint(j), tb.Config())
					}
				}
			}
		}()
	}
	wg.Wait()
	if s := reg.Stats(); s.Keys > 600+overshootSlack(600) || s.Untracked != 0 {
		t.Errorf("stats = %+v", s)
	}
}

func TestRegistryGenerations(t *testing.T) {
	reg := NewRegistry(Options{})
	c := Config{Period: time.Minute, Requests: 1}
	g1 := reg.NextGen()
	t1, _ := reg.Acquire(g1, "rule", c)
	old, _ := reg.Acquire(g1, "old", c)
	reg.Prune(g1)
	old.Hit(key("k"), t0)
	t1.Hit(key("k"), t0)

	// Revision N+1 keeps "rule" only: its counters survive; "old" stays
	// for one more generation (N-1 compatibility).
	g2 := reg.NextGen()
	if t2, _ := reg.Acquire(g2, "rule", c); t2 != t1 {
		t.Fatal("unchanged rule got a new table")
	}
	reg.Prune(g2)
	if s := reg.Stats(); s.Tables != 2 || s.Keys != 2 {
		t.Fatalf("after g2: %+v", s)
	}
	g3 := reg.NextGen()
	reg.Acquire(g3, "rule", c)
	reg.Prune(g3)
	if s := reg.Stats(); s.Tables != 1 || s.Keys != 1 {
		t.Fatalf("after g3: %+v, want old pruned", s)
	}
	// A pruned table still works for views holding it, outside the totals.
	old.Hit(key("k2"), t0)
	if s := reg.Stats(); s.Keys != 1 {
		t.Errorf("detached table counted: %+v", s)
	}
	// Changed parameters under one ID replace the table.
	g4 := reg.NextGen()
	if t4, _ := reg.Acquire(g4, "rule", Config{Period: time.Minute, Requests: 2}); t4 == t1 {
		t.Error("changed config kept the old table")
	}
	if _, ok := reg.Acquire(g4, "bad", Config{Period: 0, Requests: 1}); ok {
		t.Error("invalid config accepted")
	}
	if _, ok := reg.Acquire(g4, "bad", Config{Period: time.Second, Requests: 0}); ok {
		t.Error("zero requests accepted")
	}
}

func TestClockBackwards(t *testing.T) {
	_, tb := mkTable(t, Options{}, Config{Period: time.Second, Requests: 1})
	k := key("k")
	tb.Hit(k, t0.Add(5*time.Second))
	if r := tb.Hit(k, t0); !r.Limited {
		t.Errorf("hit with an earlier clock not limited: %+v", r)
	}
}

func TestConcurrentHits(t *testing.T) {
	reg, tb := mkTable(t, Options{MaxKeys: 64}, Config{Period: time.Minute, Requests: 1000})
	var wg sync.WaitGroup
	var mu sync.Mutex
	limited := 0
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				r := tb.Hit(key(fmt.Sprint(i%100)), t0)
				if r.Limited {
					mu.Lock()
					limited++
					mu.Unlock()
				}
			}
		}(g)
	}
	wg.Wait()
	if s := reg.Stats(); s.Keys > 64+nShards {
		t.Errorf("table grew to %d keys", s.Keys)
	}
	if tb.Len() > 64+nShards {
		t.Errorf("Len = %d", tb.Len())
	}
	_ = limited
}
