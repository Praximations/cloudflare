package conformance

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/compile"
	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/edge/reqctx"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/store"
)

func quietLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// clock is a manually advanced clock shared by the control plane and the
// edge runtimes of a test.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *clock { return &clock{t: time.Now().UTC().Truncate(time.Second)} }

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// cp is a running control plane over a memory store.
type cp struct {
	svc   *control.Service
	store *store.Memory
	hub   *configsync.Hub
	clock *clock
}

func newCP(t *testing.T) *cp {
	t.Helper()
	st := store.NewMemory()
	hub := configsync.NewHub(configsync.HubOptions{Logger: quietLogger()})
	c := &cp{store: st, hub: hub, clock: newClock()}
	svc, err := control.New(control.Options{
		Store: st, Hub: hub, Logger: quietLogger(), Now: c.clock.Now,
		Platform: compile.Platform{
			EdgeAddrs: []edgeconfig.EdgeAddr{{IP: "192.0.2.10"}},
			Nameservers: []compile.Nameserver{
				{Host: "ns1.platform.test", Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.53")}},
				{Host: "ns2.platform.test", Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.54")}},
			},
			Zone:     "platform.test",
			ZoneHSTS: true, // as platform control sets it by default
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	c.svc = svc
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- svc.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		<-done
		st.Close()
	})
	return c
}

// zone creates a zone with settings (nil: defaults).
func (c *cp) zone(t *testing.T, name string, settings *model.ZoneSettings) *model.Zone {
	t.Helper()
	z, _, err := c.svc.CreateZone(context.Background(), name, settings)
	if err != nil {
		t.Fatalf("CreateZone %s: %v", name, err)
	}
	return z
}

// published waits until the control plane has published a config that
// includes every committed write, and returns it.
func (c *cp) published(t *testing.T) *edgeconfig.Config {
	t.Helper()
	ctx := context.Background()
	deadline := time.Now().Add(10 * time.Second)
	for {
		st, err := c.svc.ConfigStatus(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if st.LastError != "" {
			t.Fatalf("publish failed: %s", st.LastError)
		}
		if st.PublishedRev >= st.StoreRev && st.PublishedRev > 0 {
			if cfg := c.hub.Current(); cfg != nil && cfg.Rev == st.PublishedRev {
				return cfg
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no config published for store revision %d (published %d)", st.StoreRev, st.PublishedRev)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// zoneOf returns the compiled zone named name.
func zoneOf(t *testing.T, cfg *edgeconfig.Config, name string) *edgeconfig.Zone {
	t.Helper()
	for i := range cfg.Zones {
		if cfg.Zones[i].Name == name {
			return &cfg.Zones[i]
		}
	}
	t.Fatalf("zone %s is not in config revision %d", name, cfg.Rev)
	return nil
}

// origin counts the requests that reach it and answers cacheably.
type origin struct {
	mu    sync.Mutex
	calls int
}

func (o *origin) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	_, _ = io.Copy(io.Discard, r.Body)
	o.mu.Lock()
	o.calls++
	o.mu.Unlock()
	w.Header().Set("Cache-Control", "public, max-age=3600")
	_, _ = io.WriteString(w, "origin")
}

func (o *origin) count() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.calls
}

// serve sends a request for zone z through h with the reqctx.Info ingress
// would attach.
func serve(h http.Handler, cfg *edgeconfig.Config, z *edgeconfig.Zone, r *http.Request) *httptest.ResponseRecorder {
	host := strings.ToLower(r.Host)
	info := &reqctx.Info{
		ID: "req-1", ConfigRev: cfg.Rev, ZoneID: z.ID, ZoneName: z.Name, Host: host, HostMatch: host,
		ClientIP: netip.MustParseAddr("198.51.100.7"), Method: r.Method, Path: r.URL.EscapedPath(),
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r.WithContext(reqctx.With(r.Context(), info)))
	return rec
}

// newRequest builds a request for host with the raw target as sent.
func newRequest(method, host, target string, body string, headers map[string]string) *http.Request {
	var b io.Reader
	if body != "" {
		b = strings.NewReader(body)
	}
	r := httptest.NewRequest(method, target, b)
	r.Host = host
	r.RemoteAddr = "198.51.100.7:1234"
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	return r
}
