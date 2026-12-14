package proxy

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"testing"

	"github.com/Praximations/cloudflare/internal/edge/egress"
	"github.com/Praximations/cloudflare/internal/edge/reqctx"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

func newGuard(t *testing.T, p egress.Policy) *egress.Guard {
	t.Helper()
	g, err := egress.NewGuard(p)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// The origin dial policy is enforced on the resolved address at connect
// time: a refused origin is answered 502 origin_forbidden, counted in
// Stats and reported to OnComplete, and is not an edge fault.
func TestOriginGuard(t *testing.T) {
	live := newEchoOrigin(t, "live")
	_, port := splitPort(t, live.URL)

	tests := []struct {
		name    string
		policy  egress.Policy
		address string // origin address; the port is live's
		want    int
	}{
		{"default refuses a loopback literal", egress.Policy{}, "127.0.0.1", http.StatusBadGateway},
		{"default refuses a name resolving to loopback", egress.Policy{}, "localhost", http.StatusBadGateway},
		{"default refuses the metadata service", egress.Policy{}, "169.254.169.254", http.StatusBadGateway},
		{"default refuses a private address", egress.Policy{}, "10.0.0.1", http.StatusBadGateway},
		{"deny beats allow", egress.Policy{AllowLoopback: true, DenyCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}}, "127.0.0.1", http.StatusBadGateway},
		// "::" is dialed as [::, 0.0.0.0]: the permitted IPv6 address fails
		// first (nothing listens there, or no IPv6 at all), then 0.0.0.0 is
		// refused; the refusal is what the request is answered with.
		{"refusal behind another address's failure", egress.Policy{AllowCIDRs: []netip.Prefix{netip.MustParsePrefix("::/128")}}, "::", http.StatusBadGateway},
		{"allow loopback", egress.Policy{AllowLoopback: true}, "127.0.0.1", http.StatusOK},
		{"allow loopback by name", egress.Policy{AllowLoopback: true}, "localhost", http.StatusOK},
		{"allow cidr", egress.Policy{AllowCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}}, "127.0.0.1", http.StatusOK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var c completions
			pv := newFakePassive()
			rt := newRT(Options{OriginGuard: newGuard(t, tt.policy), OnComplete: c.hook, Passive: pv})
			o := edgeconfig.Origin{Name: "a", Address: tt.address, Port: port}
			v := mustBuild(t, rt, simpleConfig("flexible", routeCfg("r1", "/", "p1"), poolCfg("p1", "", o)))
			edge := newEdge(t, v)
			before := live.hits.Load()
			r := get(t, edge.URL, "www.example.com", "/")
			if r.status != tt.want {
				t.Fatalf("status %d (%s), want %d", r.status, r.header.Get("X-Edge-Error"), tt.want)
			}
			st := v.Stats()
			calls := c.waitFor(t, 1)
			if tt.want == http.StatusOK {
				if st.OriginForbidden != 0 || live.hits.Load() != before+1 {
					t.Fatalf("allowed origin: stats %+v, hits %d", st, live.hits.Load()-before)
				}
				return
			}
			if got := r.header.Get("X-Edge-Error"); got != ErrOriginForbidden {
				t.Fatalf("X-Edge-Error = %q, want %q", got, ErrOriginForbidden)
			}
			if live.hits.Load() != before {
				t.Fatal("a refused origin was reached")
			}
			want := Stats{Requests: 1, Errors5xx: 1, EdgeResponses: 1, OriginForbidden: 1}
			if st != want {
				t.Fatalf("view stats %+v, want %+v (never an edge error)", st, want)
			}
			if rs := rt.Stats(); rs.OriginForbidden != 1 || rs.EdgeErrors != 0 {
				t.Fatalf("runtime stats %+v", rs)
			}
			if calls[0].info.EdgeError != ErrOriginForbidden || calls[0].status != http.StatusBadGateway {
				t.Fatalf("OnComplete saw %q %d", calls[0].info.EdgeError, calls[0].status)
			}
			// Passive health hears of it like any origin that cannot be reached.
			if got := pv.records(); !slices.Equal(got, []recordCall{{1, "p1/a", false}}) {
				t.Fatalf("passive records %v", got)
			}
		})
	}
}

// A refused origin is retried on another origin like a failed dial.
func TestOriginGuardRetriesElsewhere(t *testing.T) {
	live := newEchoOrigin(t, "live")
	_, port := splitPort(t, live.URL)
	// 127.0.0.2 is loopback too, but the operator denies it.
	g := newGuard(t, egress.Policy{AllowLoopback: true, DenyCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.2/32")}})
	denied := edgeconfig.Origin{Name: "denied", Address: "127.0.0.2", Port: port, Weight: 100}
	ok := edgeconfig.Origin{Name: "ok", Address: "127.0.0.1", Port: port, Weight: 1}
	v := mustBuild(t, newRT(Options{OriginGuard: g}), simpleConfig("flexible", routeCfg("r1", "/", "p1"), poolCfg("p1", "round_robin", denied, ok)))
	r := get(t, newEdge(t, v).URL, "www.example.com", "/")
	if r.status != http.StatusOK || r.header.Get("X-Origin") != "live" {
		t.Fatalf("status %d %q", r.status, r.header.Get("X-Edge-Error"))
	}
	if st := v.Stats(); st.OriginForbidden != 0 || st.Errors5xx != 0 {
		t.Fatalf("stats %+v: the retried request succeeded", st)
	}
}

// Tunnel origins are not dialed, so the policy does not apply to them.
func TestOriginGuardIgnoresTunnels(t *testing.T) {
	live := newEchoOrigin(t, "tunnel-backend")
	g := newGuard(t, egress.Policy{})
	tunnels := func(id string) (http.RoundTripper, bool) {
		// The connector side of the tunnel: delivers to a loopback service.
		return roundTripFunc(func(r *http.Request) (*http.Response, error) {
			r = r.Clone(r.Context())
			r.URL.Host = live.Listener.Addr().String()
			r.RequestURI = ""
			return http.DefaultTransport.RoundTrip(r)
		}), id == "t1"
	}
	o := edgeconfig.Origin{Name: "a", Address: "tunnel:t1"}
	v := mustBuild(t, newRT(Options{OriginGuard: g, Tunnels: tunnels}), simpleConfig("flexible", routeCfg("r1", "/", "p1"), poolCfg("p1", "", o)))
	if r := get(t, newEdge(t, v).URL, "www.example.com", "/"); r.status != http.StatusOK {
		t.Fatalf("tunnel origin: status %d %q", r.status, r.header.Get("X-Edge-Error"))
	}
}

func TestClassifyForbidden(t *testing.T) {
	fe := &egress.ForbiddenError{Addr: netip.MustParseAddr("127.0.0.1"), Reason: "loopback address"}
	for _, err := range []error{fe, &net.OpError{Op: "dial", Err: fe}, fmt.Errorf("wrapped: %w", &net.OpError{Op: "dial", Err: fe})} {
		if s, c := classifyError(err, false, nil); s != http.StatusBadGateway || c != ErrOriginForbidden {
			t.Errorf("%v: %d %s", err, s, c)
		}
	}
	if isEdgeFault(ErrOriginForbidden) {
		t.Fatal("origin_forbidden counted as an edge fault")
	}
	if ErrOriginForbidden == reqctx.ErrOriginUnreachable {
		t.Fatal("codes collide")
	}
}

func splitPort(t *testing.T, rawURL string) (string, uint16) {
	t.Helper()
	o := originAt(t, "x", rawURL)
	return o.Address, o.Port
}
