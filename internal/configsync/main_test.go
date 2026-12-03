package configsync

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// TestMain fails the run if any goroutine running this package's code
// outlives the tests (a leaked waiter, poller or handler).
func TestMain(m *testing.M) {
	code := m.Run()
	if code == 0 {
		if leaks := waitForLeaks(2 * time.Second); leaks != "" {
			fmt.Fprintf(os.Stderr, "goroutine leak:\n%s\n", leaks)
			code = 1
		}
	}
	os.Exit(code)
}

// waitForLeaks waits up to d for every goroutine other than the caller's to
// leave this package's code, and returns the stacks of those that did not.
func waitForLeaks(d time.Duration) string {
	deadline := time.Now().Add(d)
	for {
		leaks := leakedStacks()
		if leaks == "" || time.Now().After(deadline) {
			return leaks
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func leakedStacks() string {
	buf := make([]byte, 1<<20)
	buf = buf[:runtime.Stack(buf, true)]
	stacks := strings.Split(string(buf), "\n\n")
	var leaks []string
	for _, s := range stacks[1:] { // stacks[0] is the calling goroutine
		if strings.Contains(s, "internal/configsync.") {
			leaks = append(leaks, s)
		}
	}
	return strings.Join(leaks, "\n\n")
}

func quietLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// testConfig returns a small, valid config with a correct digest. salt
// varies the content (and so the digest).
func testConfig(epoch string, rev uint64, salt string) *edgeconfig.Config {
	ts := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	c := &edgeconfig.Config{
		Schema:    edgeconfig.SchemaVersion,
		Epoch:     epoch,
		Rev:       rev,
		Generated: ts,
		Platform: edgeconfig.Platform{
			EdgeAddrs:    []edgeconfig.EdgeAddr{{IP: "192.0.2.10"}},
			ProxiedTTL:   300,
			CDNLoopToken: "platform",
		},
		Zones: []edgeconfig.Zone{{
			ID:       "z1",
			Name:     "example.com",
			Settings: edgeconfig.ZoneSettings{SSLMode: "full", MinTLSVersion: "1.2"},
			Records:  []string{"example.com. 300 IN TXT \"" + salt + "\""},
		}},
		Pools: []edgeconfig.Pool{{
			ID: "p1", Name: "pool", Strategy: "round_robin", MinHealthy: 1,
			Origins: []edgeconfig.Origin{{Key: "p1/o1", Name: "o1", Address: "192.0.2.1", Port: 80, Weight: 1}},
			Outlier: edgeconfig.Outlier{ConsecutiveFailures: 5, BaseEjection: edgeconfig.Duration(30 * time.Second), MaxEjectedPercent: 50},
		}},
		Certs: []edgeconfig.Cert{{
			ID: "c1", ZoneID: "z1", Hostnames: []string{"example.com"},
			ChainPEM: "chain", KeyPEM: "secret-key", NotBefore: ts, NotAfter: ts.Add(24 * time.Hour), Priority: 1,
		}},
	}
	c.Digest = edgeconfig.ComputeDigest(c)
	return c
}

// fakeClock is a manually advanced clock, safe for concurrent use.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{t: time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// result carries the outcome of a call run in a goroutine.
type result[T any] struct {
	v   T
	err error
}

// async runs fn in a goroutine and returns a channel with its result.
func async[T any](fn func() (T, error)) <-chan result[T] {
	ch := make(chan result[T], 1)
	go func() {
		v, err := fn()
		ch <- result[T]{v, err}
	}()
	return ch
}

// await returns the result from ch, failing the test after d.
func await[T any](t *testing.T, ch <-chan result[T], d time.Duration) result[T] {
	t.Helper()
	select {
	case r := <-ch:
		return r
	case <-time.After(d):
		t.Fatalf("no result within %v", d)
		return result[T]{}
	}
}

// assertPending fails the test if ch delivers within a short grace period.
func assertPending[T any](t *testing.T, ch <-chan result[T]) {
	t.Helper()
	select {
	case r := <-ch:
		t.Fatalf("returned early: %v, %v", r.v, r.err)
	case <-time.After(30 * time.Millisecond):
	}
}

// waitFor polls cond until it holds, failing the test after 5s.
func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met within 5s")
		}
		time.Sleep(5 * time.Millisecond)
	}
}
