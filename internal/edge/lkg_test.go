package edge

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

func TestLKGWrittenOnlyAfterCleanWindow(t *testing.T) {
	origin := newOrigin(t, "a")
	clock := newClock()
	dir := t.TempDir()
	e := newTestEdge(t, Options{Now: clock.Now, StateDir: dir})
	path := filepath.Join(dir, lkgFile)

	mustLoad(t, e, testConfig(t, 1, origin.URL))
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("LKG written on swap: %v", err)
	}
	clock.Advance(e.o.Watchdog.Window - time.Second)
	e.checkWatchdog()
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("LKG written before the window ended: %v", err)
	}
	clock.Advance(time.Second)
	e.checkWatchdog()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("LKG not written after a clean window: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("LKG mode %v, want 0600", fi.Mode().Perm())
	}
	got, err := configsync.ReadFile(path)
	if err != nil || got.Rev != 1 {
		t.Fatalf("LKG = %v, %v", got, err)
	}

	// A faulty revision is never persisted.
	e.o.Chaos = panicOn(2)
	mustLoad(t, e, testConfig(t, 2, origin.URL))
	do(e.Handler(), "GET", "http://"+testHost+"/")
	clock.Advance(e.o.Watchdog.Window)
	e.checkWatchdog()
	if got, err := configsync.ReadFile(path); err != nil || got.Rev != 1 {
		t.Fatalf("LKG after a revert = %v, %v; want rev 1", got, err)
	}
}

func TestStartFromLKGWhileSourceIsDown(t *testing.T) {
	origin := newOrigin(t, "a")
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	dir := t.TempDir()
	lkg := testConfig(t, 5, origin.URL)
	if err := edgeconfig.Sign(lkg, priv); err != nil {
		t.Fatal(err)
	}
	if err := configsync.WriteFile(filepath.Join(dir, lkgFile), lkg); err != nil {
		t.Fatal(err)
	}
	src := &fakeSource{next: func(context.Context, configsync.Version) (*edgeconfig.Config, error) {
		return nil, errors.New("control plane unreachable")
	}}
	ln := listen(t)
	e := newTestEdge(t, Options{Source: src, StateDir: dir, TrustedKeys: edgeconfig.NewKeys(pub), Listeners: Listeners{HTTP: ln}})
	stop := runEdge(t, e)
	waitFor(t, 5*time.Second, "ready", e.Ready)

	req, _ := http.NewRequest("GET", "http://"+ln.Addr().String()+"/", nil)
	req.Host = testHost
	resp, err := http.DefaultTransport.(*http.Transport).Clone().RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "origin:a" {
		t.Fatalf("served from LKG: %d %q", resp.StatusCode, body)
	}
	if st := e.Status(); st.Applied != configsync.Of(lkg) {
		t.Fatalf("applied %+v", st.Applied)
	}
	if have, ok := src.firstHave(); !ok || have != configsync.Of(lkg) {
		t.Fatalf("first Next asked with have=%+v, want the LKG version", have)
	}
	// The LKG is the revert target and is not watched again.
	e.mu.Lock()
	good, live := e.good, e.cur.gen
	e.mu.Unlock()
	if good == nil || good != live {
		t.Fatal("the LKG generation is not the revert target")
	}
	if _, _, watching := e.wd.Watching(); watching {
		t.Fatal("the LKG generation is being watched")
	}
	if err := stop(); err != nil {
		t.Fatalf("Run: %v", err)
	}
}

func TestBadLKGIsIgnored(t *testing.T) {
	origin := newOrigin(t, "a")
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	tests := []struct {
		name  string
		keys  edgeconfig.Keys
		write func(t *testing.T, path string)
	}{
		{"missing", nil, func(*testing.T, string) {}},
		{"corrupt", nil, func(t *testing.T, path string) {
			if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"digest mismatch", nil, func(t *testing.T, path string) {
			c := testConfig(t, 5, origin.URL)
			c.Digest = "0000"
			writeRaw(t, path, c)
		}},
		{"unsigned with trusted keys", edgeconfig.NewKeys(pub), func(t *testing.T, path string) {
			writeRaw(t, path, testConfig(t, 5, origin.URL))
		}},
		{"does not build", nil, func(t *testing.T, path string) {
			writeRaw(t, path, testConfig(t, 5, origin.URL, func(c *edgeconfig.Config) { c.Pools = append(c.Pools, c.Pools[0]) }))
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			tc.write(t, filepath.Join(dir, lkgFile))
			e := newTestEdge(t, Options{StateDir: dir, TrustedKeys: tc.keys})
			if v, ok := e.loadLKG(); ok || v != (configsync.Version{}) {
				t.Fatalf("loadLKG = %+v, %v", v, ok)
			}
			if e.live.Load() != nil {
				t.Fatal("a bad LKG became live")
			}
			if st := e.Status(); st.Rejected != nil || st.Error != "" {
				t.Fatalf("a bad LKG was reported as a rejected config: %+v", st)
			}
			// The edge still loads configs from the source.
			next := testConfig(t, 6, origin.URL)
			if err := edgeconfig.Sign(next, priv); err != nil {
				t.Fatal(err)
			}
			mustLoad(t, e, next)
		})
	}
}

func writeRaw(t *testing.T, path string, c *edgeconfig.Config) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := edgeconfig.Encode(f, c); err != nil {
		t.Fatal(err)
	}
}

func TestLKGWriteFailureRaisesAlarm(t *testing.T) {
	origin := newOrigin(t, "a")
	clock := newClock()
	// StateDir is a regular file: every write fails.
	dir := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(dir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	e := newTestEdge(t, Options{Now: clock.Now, StateDir: dir})
	mustLoad(t, e, testConfig(t, 1, origin.URL))
	markGood(t, e, clock)
	if st := e.Status(); !slices.Contains(st.Alarms, AlarmLKGWriteFailed) {
		t.Fatalf("alarms = %v", st.Alarms)
	}
	// Serving is unaffected; a later successful write clears the alarm.
	if rec := do(e.Handler(), "GET", "http://"+testHost+"/"); rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	e.o.StateDir = t.TempDir()
	mustLoad(t, e, testConfig(t, 2, origin.URL))
	markGood(t, e, clock)
	if st := e.Status(); slices.Contains(st.Alarms, AlarmLKGWriteFailed) {
		t.Fatalf("alarm not cleared: %v", st.Alarms)
	}
}
