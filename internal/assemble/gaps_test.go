package assemble

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/control"
)

// F1: token rotations are spread over a tenth of the second half of the
// lifetime, so that nodes enrolled together do not rotate together at
// every half-life; a token already due is rotated at once.
func TestRotateWaitSpreadsRotations(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	// Issued now, expires in 2h: RotateAfter is the half-life, in 1h.
	id := &configsync.Identity{NodeID: "nd", Token: "t", IssuedAt: now, ExpiresAt: now.Add(2 * time.Hour)}
	half := id.RotateAfter().Sub(now)
	spread := id.ExpiresAt.Sub(id.RotateAfter()) / rotateSpread
	for _, tc := range []struct {
		name   string
		id     *configsync.Identity
		jitter func(int64) int64
		want   time.Duration
	}{
		{"no randomness", id, nil, half},
		{"lowest draw", id, func(int64) int64 { return 0 }, half},
		{"highest draw", id, func(n int64) int64 { return n - 1 }, half + spread - 1},
		{"draws out of range are clamped", id, func(n int64) int64 { return n * 3 }, half + spread - 1},
		{"negative draw", id, func(int64) int64 { return -5 }, half},
		{"due already: at once", &configsync.Identity{IssuedAt: now.Add(-3 * time.Hour), ExpiresAt: now.Add(time.Hour)},
			func(n int64) int64 { return n - 1 }, 0},
	} {
		e := &Edge{now: func() time.Time { return now }, jitter: tc.jitter}
		if got := e.rotateWait(tc.id); got != tc.want {
			t.Errorf("%s: rotateWait = %v, want %v", tc.name, got, tc.want)
		}
	}

	// 1000 nodes enrolled at the same instant rotate over the whole spread
	// (6 minutes of a 2h token), none of a tenth of it holding more than
	// twice its share. Seeded: deterministic.
	const nodes, buckets = 1000, 10
	r := rand.New(rand.NewPCG(7, 7))
	e := &Edge{now: func() time.Time { return now }, jitter: r.Int64N}
	var hist [buckets]int
	for range nodes {
		w := e.rotateWait(id) - half
		if w < 0 || w >= spread {
			t.Fatalf("rotation %v after the half-life, want within [0, %v)", w, spread)
		}
		hist[int(w*buckets/spread)]++
	}
	for i, n := range hist {
		if n > 2*nodes/buckets || n == 0 {
			t.Errorf("rotations per tenth of the spread = %v (bucket %d)", hist, i)
			break
		}
	}
}

// syncBuffer is a log destination safe for concurrent writers.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// F6: a standalone edge logs a config file it skips to its own logger and
// reports the rejection in its status; the last good config keeps being
// served.
func TestFileSourceEdgeReportsBadFiles(t *testing.T) {
	s := startControl(t, ControlConfig{Options: control.Options{DevMode: true}})
	_, rev := s.createZone(t, "file.test")
	deadline := time.Now().Add(5 * time.Second)
	for s.ctl.Hub.Current() == nil || s.ctl.Hub.Current().Rev < rev {
		if time.Now().After(deadline) {
			t.Fatal("revision not published")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cur := s.ctl.Hub.Current()
	path := filepath.Join(t.TempDir(), "config.json")
	if err := configsync.WriteFile(path, cur); err != nil {
		t.Fatal(err)
	}
	var logs syncBuffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	e, err := NewEdge(context.Background(), EdgeConfig{EdgeID: "standalone", ConfigFile: path, Logger: log})
	if err != nil {
		t.Fatal(err)
	}
	runEdge(t, e)
	waitEdgeApplied(t, e, cur.Rev)
	if !strings.Contains(logs.String(), "config file loaded") {
		t.Errorf("the file source does not log to the edge's logger:\n%s", logs.String())
	}

	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(`{"schema":1,"epoch":"e","rev":99,`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
	// Two checks of the file (DefaultFilePoll) and a sync round.
	deadline = time.Now().Add(4*DefaultFilePoll + 5*time.Second)
	for {
		st := e.Edge.Status()
		if st.Rejected != nil && st.Error != "" && strings.Contains(logs.String(), "config file skipped") {
			if st.Rejected.Rev != 99 || st.Applied.Rev != cur.Rev {
				t.Fatalf("rejected %+v, applied %+v; want rejected rev 99, applied rev %d", st.Rejected, st.Applied, cur.Rev)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("bad file not reported: rejected %+v, error %q, logs:\n%s", st.Rejected, st.Error, logs.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// connTracker follows a test server's connections.
type connTracker struct {
	mu    sync.Mutex
	state map[net.Conn]http.ConnState
}

func (c *connTracker) track(conn net.Conn, s http.ConnState) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.state[conn] = s
}

// counts returns how many connections the server saw and how many are
// still open.
func (c *connTracker) counts() (seen, open int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, s := range c.state {
		if s != http.StateClosed && s != http.StateHijacked {
			open++
		}
	}
	return len(c.state), open
}

// Hardening (a): the edge does not keep idle connections to the control
// plane open after it stopped (Run) or was released without running
// (Close): neither those of the HTTP source's own transport, nor (review
// sync-2) those of a caller-supplied HTTPClient (cmd/platform builds one
// with --control-ca-file), nor those of the client that enrolled the node.
func TestEdgeClosesControlPlaneConnections(t *testing.T) {
	given := func(cfg *EdgeConfig) {
		cfg.HTTPClient = &http.Client{Transport: &http.Transport{Proxy: http.ProxyFromEnvironment}}
	}
	enrolls := func(t *testing.T) func(cfg *EdgeConfig) {
		return func(cfg *EdgeConfig) {
			cfg.Token, cfg.JoinToken, cfg.StateDir = "", "jt_test.secret", t.TempDir()
		}
	}
	for _, tc := range []struct {
		name   string
		run    bool
		report bool // Close: send a report first, so a connection is kept for reuse
		cfg    func(t *testing.T) func(*EdgeConfig)
	}{
		{name: "Close", report: true},
		{name: "Run", run: true},
		{name: "Close with the caller's client", report: true, cfg: func(*testing.T) func(*EdgeConfig) { return given }},
		{name: "Run with the caller's client", run: true, cfg: func(*testing.T) func(*EdgeConfig) { return given }},
		{name: "Close after enrolling", cfg: enrolls},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := &connTracker{state: map[net.Conn]http.ConnState{}}
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == configsync.EnrollPath {
					now := time.Now()
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusCreated)
					_ = json.NewEncoder(w).Encode(configsync.Identity{NodeID: "nd_e", Token: "node-token", IssuedAt: now, ExpiresAt: now.Add(time.Hour)})
					return
				}
				http.Error(w, "busy", http.StatusServiceUnavailable)
			}))
			srv.Config.ConnState = tr.track
			srv.Start()
			defer srv.Close()

			cfg := EdgeConfig{EdgeID: "e", ControlURL: srv.URL, Token: "t", Logger: quiet()}
			if tc.cfg != nil {
				tc.cfg(t)(&cfg)
			}
			e, err := NewEdge(context.Background(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			switch {
			case tc.run:
				ctx, cancel := context.WithCancel(context.Background())
				done := make(chan error, 1)
				go func() { done <- e.Run(ctx) }()
				waitFor(t, "a poll", func() bool { seen, _ := tr.counts(); return seen > 0 })
				cancel()
				select {
				case err := <-done:
					if err != nil {
						t.Fatalf("Run: %v", err)
					}
				case <-time.After(20 * time.Second):
					t.Fatal("Run did not return")
				}
			default:
				if tc.report {
					ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					defer cancel()
					if err := e.HTTPSource.Report(ctx, configsync.Status{EdgeID: "e"}); err != nil {
						t.Fatal(err)
					}
					if err := e.HTTPSource.Flush(ctx); err == nil {
						t.Fatal("report accepted by a busy control plane")
					}
				}
				if _, open := tr.counts(); open == 0 {
					t.Fatal("no connection kept for reuse: the test proves nothing")
				}
				if err := e.Close(); err != nil {
					t.Fatal(err)
				}
			}
			waitFor(t, "connections closed", func() bool { _, open := tr.counts(); return open == 0 })
		})
	}
}

// waitFor polls cond until it holds or 10s pass.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
