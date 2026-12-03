package control

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/compile"
	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/store"
)

// TestMain fails the run if any goroutine running this package's code
// outlives the tests (a leaked loop or issuance).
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

func waitForLeaks(d time.Duration) string {
	deadline := time.Now().Add(d)
	for {
		buf := make([]byte, 1<<20)
		buf = buf[:runtime.Stack(buf, true)]
		var leaks []string
		for _, s := range strings.Split(string(buf), "\n\n")[1:] {
			if strings.Contains(s, "internal/control.") {
				leaks = append(leaks, s)
			}
		}
		if len(leaks) == 0 || time.Now().After(deadline) {
			return strings.Join(leaks, "\n\n")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func quietLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// fakeClock is a manually advanced clock.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock() *fakeClock { return &fakeClock{t: time.Now().UTC().Truncate(time.Second)} }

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

func testPlatform() compile.Platform {
	return compile.Platform{
		EdgeAddrs: []edgeconfig.EdgeAddr{{IP: "192.0.2.10"}},
		Nameservers: []compile.Nameserver{
			{Host: "ns1.platform.test", Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.53")}},
			{Host: "ns2.platform.test", Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.54")}},
			{Host: "ns3.platform.test", Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.55")}},
		},
		Zone: "platform.test",
	}
}

type testEnv struct {
	svc   *Service
	store *store.Memory
	hub   *configsync.Hub
}

// newEnv returns a service over a fresh memory store. mod may adjust the
// options before New.
func newEnv(t *testing.T, mod ...func(*Options)) *testEnv {
	t.Helper()
	st := store.NewMemory()
	t.Cleanup(func() { st.Close() })
	hub := configsync.NewHub(configsync.HubOptions{Logger: quietLogger()})
	o := Options{Store: st, Hub: hub, Platform: testPlatform(), Logger: quietLogger()}
	for _, m := range mod {
		m(&o)
	}
	svc, err := New(o)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return &testEnv{svc: svc, store: st, hub: hub}
}

// run starts the service's background loops until the test ends.
func (e *testEnv) run(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- e.svc.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Run: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("Run did not return after cancel")
		}
	})
}

// noAutoCert are zone settings without automatic certificates, so tests
// that count certificates or versions are not disturbed.
func noAutoCert() *model.ZoneSettings {
	st := model.DefaultZoneSettings()
	st.AutoCertificates = false
	return &st
}

func (e *testEnv) zone(t *testing.T, name string) *model.Zone {
	t.Helper()
	z, _, err := e.svc.CreateZone(context.Background(), name, noAutoCert())
	if err != nil {
		t.Fatalf("CreateZone(%s): %v", name, err)
	}
	return z
}

func (e *testEnv) record(t *testing.T, zoneID, name string, typ model.RecordType, content string, proxied bool) *model.Record {
	t.Helper()
	r, _, err := e.svc.CreateRecord(context.Background(), zoneID, &model.Record{Name: name, Type: typ, Content: content, Proxied: proxied})
	if err != nil {
		t.Fatalf("CreateRecord(%s %s %s): %v", name, typ, content, err)
	}
	return r
}

func (e *testEnv) pool(t *testing.T, name string, addrs ...string) *model.Pool {
	t.Helper()
	p := &model.Pool{Name: name}
	for i, a := range addrs {
		p.Origins = append(p.Origins, model.Origin{Name: fmt.Sprintf("o%d", i+1), Address: a})
	}
	out, _, err := e.svc.CreatePool(context.Background(), p)
	if err != nil {
		t.Fatalf("CreatePool(%s): %v", name, err)
	}
	return out
}

// waitFor polls cond until it holds or d passes.
func waitFor(t *testing.T, d time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// wantValidation fails unless err is a *model.ValidationError whose text
// contains sub.
func wantValidation(t *testing.T, err error, sub string) {
	t.Helper()
	var ve *model.ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("err = %v (%T), want *model.ValidationError", err, err)
	}
	if !strings.Contains(err.Error(), sub) {
		t.Fatalf("err = %q, want it to contain %q", err, sub)
	}
}

// zoneContentRev returns the stored ContentRev of zone id.
func (e *testEnv) zoneContentRev(t *testing.T, id string) model.Rev {
	t.Helper()
	z, err := e.svc.GetZone(context.Background(), id)
	if err != nil {
		t.Fatalf("GetZone: %v", err)
	}
	return z.ContentRev
}
