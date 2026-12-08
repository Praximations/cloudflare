package testenv

import (
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/rollout"
)

func TestMain(m *testing.M) { Main(m) }

// TestEnv covers Start's result: the exported fields, the API with and
// without the admin token, and every edge known to the control plane.
func TestEnv(t *testing.T) {
	env := Start(t, Options{Edges: 2})
	if env.Control.DevCA == nil || env.URL == "" || env.AdminToken == "" {
		t.Fatal("Env fields not set")
	}
	if r := env.Do("GET", "/api/v1/zones", nil); r.Status != http.StatusOK {
		t.Fatalf("list zones: %d %s", r.Status, r.Body)
	}
	token := env.AdminToken
	env.AdminToken = "wrong"
	if r := env.Do("GET", "/api/v1/zones", nil); r.Status != http.StatusUnauthorized {
		t.Fatalf("wrong token: %d", r.Status)
	}
	env.AdminToken = token
	if n := len(env.Edges()); n != 2 {
		t.Fatalf("Edges: %d", n)
	}
	for i, e := range env.Edges() {
		if want := fmt.Sprintf("edge-%d", i); e.ID() != want {
			t.Errorf("edge %d ID %q, want %q", i, e.ID(), want)
		}
		if st, ok := env.HubEdge(i); !ok || !st.Live {
			t.Errorf("edge %d: hub state %+v, known %v", i, st, ok)
		}
	}
}

// site creates a flexible zone example.test with a proxied www routed to
// origin and returns the zone and the last write's revision.
func site(t *testing.T, env *Env, origin *Origin) (*model.Zone, uint64) {
	t.Helper()
	zone, _ := env.CreateZone("example.test", map[string]any{"ssl_mode": "flexible"})
	env.CreateRecord(zone.ID, model.Record{Name: "www", Type: "A", Content: "192.0.2.10", Proxied: true})
	pool, _ := env.CreatePool(model.Pool{Name: "web", Origins: []model.Origin{origin.PoolOrigin("o1")}})
	_, rev := env.CreateRoute(zone.ID, model.Route{Host: "www.example.test", Pools: []string{pool.ID}})
	return zone, rev
}

func hello(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "hello "+r.Host) }

// get fetches url through edge i and returns the status and body.
func get(t *testing.T, env *Env, i int, url string) (int, string) {
	t.Helper()
	resp, err := env.HTTPClient(i).Get(url)
	if err != nil {
		t.Fatalf("GET %s through edge %d: %v", url, i, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("GET %s through edge %d: body: %v", url, i, err)
	}
	return resp.StatusCode, string(body)
}

// TestOriginAndHTTP covers Origin, the typed API helpers, WaitCertificate,
// HTTPClient over HTTP and HTTPS, and DNS over UDP and TCP.
func TestOriginAndHTTP(t *testing.T) {
	env := Start(t, Options{})
	origin := env.Origin(http.HandlerFunc(hello))
	zone, rev := site(t, env, origin)
	env.WaitApplied(rev)

	for _, url := range []string{"http://www.example.test/", "https://www.example.test/"} {
		if strings.HasPrefix(url, "https:") {
			env.WaitCertificate(zone.ID, "www.example.test")
		}
		if status, body := get(t, env, 0, url); status != http.StatusOK || body != "hello www.example.test" {
			t.Fatalf("GET %s: %d %q", url, status, body)
		}
	}
	for _, in := range []*dns.Msg{env.DNS(0).Query("www.example.test", dns.TypeA), env.DNS(0).QueryTCP("www.example.test", dns.TypeA)} {
		if len(in.Answer) != 1 || in.Answer[0].(*dns.A).A.String() != EdgeIPv4 {
			t.Fatalf("DNS: %v", in.Answer)
		}
	}
	origin.Close()
	origin.Close() // idempotent
	if status, _ := get(t, env, 0, "http://www.example.test/"); status != http.StatusBadGateway {
		t.Fatalf("GET with the origin closed: %d, want 502", status)
	}
}

// TestRestartEdge covers StopEdge, StartEdge and RestartEdge: the edge
// comes back on the same addresses, its cached HTTP client follows it,
// and it picks up revisions made while it was stopped.
func TestRestartEdge(t *testing.T) {
	env := Start(t, Options{})
	origin := env.Origin(http.HandlerFunc(hello))
	zone, rev := site(t, env, origin)
	env.WaitApplied(rev)
	e := env.Edge(0)
	before := e.Addrs()

	env.RestartEdge(0)
	if got := e.Addrs(); got != before {
		t.Errorf("addresses after restart %+v, want %+v", got, before)
	}
	e.WaitApplied(rev)
	if status, body := get(t, env, 0, "http://www.example.test/"); status != http.StatusOK || body != "hello www.example.test" {
		t.Fatalf("GET after restart: %d %q", status, body)
	}

	env.StopEdge(0)
	env.StopEdge(0) // no-op
	_, rev = env.CreateRecord(zone.ID, model.Record{Name: "new", Type: "TXT", Content: "while stopped"})
	env.StartEdge(0)
	e.WaitApplied(rev)
	if in := env.DNS(0).Query("new.example.test", dns.TypeTXT); len(in.Answer) != 1 {
		t.Fatalf("TXT after restart: %v", in.Answer)
	}
}

// TestStopControl covers StopControl with HTTPSync: the edge loses contact,
// keeps serving what it runs (fail static), and teardown still stops
// everything (StopControl is idempotent).
func TestStopControl(t *testing.T) {
	env := Start(t, Options{HTTPSync: true})
	if !strings.HasPrefix(env.Edge(0).ID(), "nd_") {
		t.Fatalf("enrolled edge ID %q, want a node ID", env.Edge(0).ID())
	}
	origin := env.Origin(http.HandlerFunc(hello))
	zone, rev := site(t, env, origin)
	env.WaitApplied(rev)
	// The zone's certificate is stored as a later revision in the
	// background: let it land before the stop, so that the edge's revision
	// cannot change underneath the checks below.
	env.WaitCertificate(zone.ID, "www.example.test")

	env.StopControl()
	env.StopControl() // idempotent
	before := env.Edge(0).Status().Applied
	if before.Rev < rev {
		t.Fatalf("applied revision %d after the stop, want at least %d", before.Rev, rev)
	}
	if resp, err := (&http.Client{Timeout: 2 * time.Second}).Get(env.URL + "/healthz"); err == nil {
		resp.Body.Close()
		t.Fatal("the control plane still answers")
	}
	if status, body := get(t, env, 0, "http://www.example.test/"); status != http.StatusOK || body != "hello www.example.test" {
		t.Fatalf("GET with the control plane stopped: %d %q", status, body)
	}
	if got := env.Edge(0).Status().Applied; got != before {
		t.Fatalf("applied %+v with the control plane stopped, want %+v (what it ran at the stop)", got, before)
	}
}

// TestStagedLane covers Options.Lane and Options.Control: Start approves
// the seed hold, and a later revision reaches the canary edge first and
// the other edge only after the canary stage's bake.
func TestStagedLane(t *testing.T) {
	const bake = time.Second
	env := Start(t, Options{
		Edges: 2,
		Lane:  rollout.LaneNormal,
		Control: func(o *control.Options) {
			o.RolloutPlans = map[rollout.Lane][]rollout.Stage{
				rollout.LaneNormal: {{Name: "canary", Bake: bake}, {Name: "100%", Percent: 100}},
			}
		},
	})
	var st struct {
		Phase        string    `json:"phase"`
		Stable       uint64    `json:"stable"`
		Candidate    uint64    `json:"candidate"`
		StageName    string    `json:"stage_name"`
		StageStarted time.Time `json:"stage_started"`
		Restored     string    `json:"restored"`
	}
	env.Call("GET", "/api/v1/config/rollout", nil, &st)
	if st.Restored != "approved" || st.Stable == 0 {
		t.Fatalf("rollout after Start: %+v, want the seed hold approved", st)
	}

	_, rev := env.CreateZone("example.test", nil)
	var canaryStarted time.Time
	var candidate uint64
	env.Eventually("the canary alone runs the new revision", func() error {
		env.Call("GET", "/api/v1/config/rollout", nil, &st)
		// The zone's certificate is stored as a later revision in the
		// background, and the publisher may fold both revisions into one
		// candidate: any candidate from rev on is the change.
		if st.Candidate < rev || st.StageName != "canary" {
			return fmt.Errorf("rollout %+v", st)
		}
		canaryStarted, candidate = st.StageStarted, st.Candidate
		n := 0
		for _, e := range env.Edges() {
			if e.Status().Applied.Rev >= candidate {
				n++
			}
		}
		if n != 1 {
			return fmt.Errorf("%d edges run revision %d", n, candidate)
		}
		return nil
	})
	env.WaitApplied(candidate)
	if waited := time.Since(canaryStarted); canaryStarted.IsZero() || waited < bake {
		t.Errorf("every edge ran the revision %s after the canary stage started (%v), want at least the bake (%s)", waited, canaryStarted, bake)
	}
	env.Eventually("the rollout completes", func() error {
		env.Call("GET", "/api/v1/config/rollout", nil, &st)
		if st.Phase != "complete" || st.Stable < rev {
			return fmt.Errorf("rollout %+v", st)
		}
		return nil
	})
}

// TestLogBuffer covers the failure-report log buffer's bound.
func TestLogBuffer(t *testing.T) {
	const limit = 64
	tests := []struct {
		name   string
		writes []string
		want   string // suffix of the buffer
		drop   bool   // the marker is expected
	}{
		{"fits", []string{"a\n", "b\n"}, "a\nb\n", false},
		{"overflows", []string{strings.Repeat("x", 30) + "\n", strings.Repeat("y", 30) + "\n", "last\n"}, "last\n", true},
		{"one large write", []string{strings.Repeat("z", 3*limit) + "end\n"}, "end\n", false},
		{"many writes", slices.Repeat([]string{"line\n"}, 100), "line\nline\n", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := newLogBuffer(limit)
			for _, w := range tt.writes {
				if n, err := b.Write([]byte(w)); n != len(w) || err != nil {
					t.Fatalf("Write(%d bytes) = %d, %v", len(w), n, err)
				}
			}
			got := b.String()
			if len(got) > limit+2*len(droppedMarker) {
				t.Errorf("%d bytes kept, limit %d", len(got), limit)
			}
			if !strings.HasSuffix(got, tt.want) {
				t.Errorf("buffer %q does not end with %q", got, tt.want)
			}
			if strings.Contains(got, droppedMarker) != tt.drop {
				t.Errorf("buffer %q: dropped marker %v, want %v", got, !tt.drop, tt.drop)
			}
		})
	}
}
