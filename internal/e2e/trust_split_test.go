package e2e

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/miekg/dns"

	"github.com/Praximations/cloudflare/internal/assemble"
	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edge"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/testenv"
)

// The test-only signature algorithm stands for a new algorithm the
// control plane does not sign with yet.
func init() { edgeconfig.RegisterTestAlgorithm() }

// TestTrustNewAlgorithmBeforeRequiringIt walks an edge through adding a
// signature algorithm (trust split): trusting a key of it before the
// control plane signs with it changes nothing but an alarm; requiring it
// before then makes the edge refuse its last-known-good and the source's
// configs and alarm; once configs carry its signature, the edge accepts
// them, and a not-requiring edge reports that it can be required.
//
// The control plane signs with ed25519 only (its signing keys are ed25519
// keys); a source wrapper adds the test algorithm's signature to what the
// edge receives once "dual-signing" is switched on, as a control plane
// signing with both algorithms would.
func TestTrustNewAlgorithmBeforeRequiringIt(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	newKey := edgeconfig.TestHMACKey("trust-split e2e test key")
	alg := edgeconfig.AlgTestHMAC
	edOnly := edgeconfig.NewKeys(pub)
	both := edgeconfig.NewKeys(pub)
	if _, err := both.Add(alg, newKey); err != nil {
		t.Fatal(err)
	}

	var (
		mu       sync.Mutex
		trusted  = edOnly
		required []string // nil: the default (ed25519)
	)
	set := func(k edgeconfig.Keys, req []string) {
		mu.Lock()
		defer mu.Unlock()
		trusted, required = k, req
	}
	src := &gatedCoSigner{signer: edgeconfig.NewTestHMACSigner(newKey)}
	src.setOnline(true)
	logs := &lockedBuffer{}
	env := testenv.Start(t, testenv.Options{
		SigningKeys: []ed25519.PrivateKey{priv},
		TrustedKeys: edOnly,
		Logger:      slog.New(slog.NewTextHandler(logs, nil)),
		Edge: func(_ int, cfg *assemble.EdgeConfig) {
			mu.Lock()
			cfg.TrustedKeys, cfg.RequiredSigAlgs = trusted, slices.Clone(required)
			mu.Unlock()
			tune := cfg.Tune
			cfg.Tune = func(o *edge.Options) {
				if tune != nil {
					tune(o)
				}
				o.Source = src.wrap(o.Source)
			}
		},
	})
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("platform logs:\n%s", logs.String())
		}
	})
	ed := env.Edge(0)
	unsignedAlarm := edge.AlarmSigAlgUnsignedPrefix + alg
	requirableAlarm := edge.AlarmSigAlgRequirablePrefix + alg

	zone, _ := env.CreateZone("trust.test", nil)
	_, rev := env.CreateRecord(zone.ID, model.Record{Name: "a", Type: "A", Content: "192.0.2.31"})
	env.WaitApplied(rev)
	ed.WaitLKG(rev)
	if st := ed.Status(); len(trustAlarmsOf(st)) != 0 {
		t.Fatalf("ed25519-only edge: trust alarms %q", st.Alarms)
	}

	// 1. Trust a key of the new algorithm before the control plane signs
	// with it, and restart with the source unreachable: the edge serves
	// its ed25519-signed last-known-good, and says that configs are not
	// signed with the new algorithm.
	set(both, nil)
	src.setOnline(false)
	env.RestartEdge(0)
	ed.WaitApplied(rev)
	if code := ready(t, env, 0); code != http.StatusOK {
		t.Fatalf("trusting a new algorithm: /readyz %d, want 200 (serving the last-known-good)", code)
	}
	wantDNS(t, env, "a.trust.test", "192.0.2.31")
	st := ed.Status()
	if got := trustAlarmsOf(st); !slices.Equal(got, []string{unsignedAlarm}) {
		t.Fatalf("trusting a new algorithm: trust alarms %q, want only %s", got, unsignedAlarm)
	}
	if !strings.Contains(metrics(t, env), "edge_sig_algs_unsigned 1") {
		t.Fatal("edge_sig_algs_unsigned is not 1")
	}
	env.Eventually("the WARN line naming the algorithm", func() error {
		if !logged(logs.String(), "level=WARN", "trusted but not yet required; configs are not signed with it", "alg="+alg) {
			return errors.New("not logged")
		}
		return nil
	})

	// ... and it accepts new configs, still signed with ed25519 only.
	src.setOnline(true)
	_, rev = env.CreateRecord(zone.ID, model.Record{Name: "b", Type: "A", Content: "192.0.2.32"})
	env.WaitApplied(rev)
	ed.WaitLKG(rev)
	wantDNS(t, env, "b.trust.test", "192.0.2.32")
	if got := trustAlarmsOf(ed.Status()); !slices.Equal(got, []string{unsignedAlarm}) {
		t.Fatalf("new config: trust alarms %q, want only %s", got, unsignedAlarm)
	}
	env.Eventually("the control plane sees "+unsignedAlarm, func() error {
		if hs, ok := env.HubEdge(0); !ok || !slices.Contains(hs.Alarms, unsignedAlarm) {
			return fmt.Errorf("hub alarms %q", hs.Alarms)
		}
		return nil
	})

	// 2. Require the new algorithm before the control plane signs with it:
	// the edge refuses its last-known-good and the source's config, serves
	// nothing, and alarms.
	set(both, []string{edgeconfig.AlgEd25519, alg})
	env.RestartEdge(0)
	env.Eventually("the edge rejects the source's config", func() error {
		if st := ed.Status(); st.Rejected == nil || st.Rejected.Rev != rev {
			return fmt.Errorf("rejected %v, error %q", st.Rejected, st.Error)
		}
		return nil
	})
	st = ed.Status()
	if st.Applied.Rev != 0 || !strings.Contains(st.Error, "no signature from a trusted key") || !strings.Contains(st.Error, alg) {
		t.Fatalf("requiring %s early: applied %d, error %q; want nothing applied, a signature error naming the algorithm", alg, st.Applied.Rev, st.Error)
	}
	if got := trustAlarmsOf(st); !slices.Equal(got, []string{edge.AlarmLKGUntrusted}) {
		t.Fatalf("requiring %s early: trust alarms %q, want only %s", alg, got, edge.AlarmLKGUntrusted)
	}
	if code := ready(t, env, 0); code != http.StatusServiceUnavailable {
		t.Fatalf("requiring %s early: /readyz %d, want 503", alg, code)
	}
	if m := env.DNS(0).Query("a.trust.test", dns.TypeA); m.Rcode != dns.RcodeRefused {
		t.Fatalf("requiring %s early: DNS %s, want REFUSED", alg, dns.RcodeToString[m.Rcode])
	}
	if !logged(logs.String(), "alarm="+edge.AlarmLKGUntrusted, "-require-sig-alg") {
		t.Fatal("the lkg_untrusted line does not mention -require-sig-alg")
	}

	// 3. Once configs carry the new algorithm's signature, the requiring
	// edge accepts them and the alarm clears.
	src.setDualSign(true)
	_, rev = env.CreateRecord(zone.ID, model.Record{Name: "c", Type: "A", Content: "192.0.2.33"})
	env.WaitApplied(rev)
	ed.WaitLKG(rev)
	if st := ed.Status(); len(trustAlarmsOf(st)) != 0 || st.Applied.Rev < rev {
		t.Fatalf("dual-signed: applied %d, trust alarms %q; want %d, none", st.Applied.Rev, st.Alarms, rev)
	}
	if code := ready(t, env, 0); code != http.StatusOK {
		t.Fatalf("dual-signed: /readyz %d, want 200", code)
	}
	wantDNS(t, env, "c.trust.test", "192.0.2.33")

	// 4. An edge that trusts but does not require the algorithm, with a
	// dual-signed last-known-good, reports that it can be required, even
	// before it reaches the source.
	set(both, nil)
	src.setOnline(false)
	env.RestartEdge(0)
	ed.WaitApplied(rev)
	if got := trustAlarmsOf(ed.Status()); !slices.Equal(got, []string{requirableAlarm}) {
		t.Fatalf("dual-signed, not required: trust alarms %q, want only %s", got, requirableAlarm)
	}
	if !strings.Contains(metrics(t, env), "edge_sig_algs_requirable 1") {
		t.Fatal("edge_sig_algs_requirable is not 1")
	}
	src.setOnline(true)
}

// gatedCoSigner wraps an edge's config source: while offline its Next
// blocks (the control plane is unreachable, so the edge runs on what it
// has); with dual-signing on, it adds a signature by signer to every
// config, as a control plane that signs with both algorithms would.
type gatedCoSigner struct {
	signer edgeconfig.Signer

	mu       sync.Mutex
	online   chan struct{} // closed while online
	dualSign bool
}

func (g *gatedCoSigner) setOnline(on bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	switch {
	case g.online == nil:
		g.online = make(chan struct{})
		if on {
			close(g.online)
		}
	case on:
		select {
		case <-g.online:
		default:
			close(g.online)
		}
	default:
		select {
		case <-g.online:
			g.online = make(chan struct{})
		default:
		}
	}
}

func (g *gatedCoSigner) setDualSign(on bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.dualSign = on
}

func (g *gatedCoSigner) wrap(s configsync.Source) configsync.Source {
	return coSignedSource{Source: s, g: g}
}

type coSignedSource struct {
	configsync.Source
	g *gatedCoSigner
}

func (s coSignedSource) Next(ctx context.Context, have configsync.Version) (*edgeconfig.Config, error) {
	s.g.mu.Lock()
	online := s.g.online
	s.g.mu.Unlock()
	select {
	case <-online:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	c, err := s.Source.Next(ctx, have)
	if err != nil || c == nil {
		return c, err
	}
	s.g.mu.Lock()
	dual := s.g.dualSign
	s.g.mu.Unlock()
	if dual {
		if err := edgeconfig.SignWith(c, s.g.signer); err != nil {
			return nil, err
		}
	}
	return c, nil
}

// Flush passes a Flusher's flush through (the edge flushes its reports).
func (s coSignedSource) Flush(ctx context.Context) error {
	if f, ok := s.Source.(configsync.Flusher); ok {
		return f.Flush(ctx)
	}
	return nil
}

// trustAlarmsOf returns st's signature-trust alarms, sorted.
func trustAlarmsOf(st configsync.Status) []string {
	var out []string
	for _, a := range st.Alarms {
		if a == edge.AlarmUnsignedConfig || a == edge.AlarmLKGUntrusted || a == edge.AlarmLKGCorrupt ||
			strings.HasPrefix(a, edge.AlarmSigAlgUnsignedPrefix) || strings.HasPrefix(a, edge.AlarmSigAlgRequirablePrefix) {
			out = append(out, a)
		}
	}
	slices.Sort(out)
	return out
}

// wantDNS fails the test unless edge 0 answers name's A query with addr.
func wantDNS(t *testing.T, env *testenv.Env, name, addr string) {
	t.Helper()
	if got := answers(env.DNS(0).Query(name, dns.TypeA)); !slices.Equal(got, []string{addr}) {
		t.Fatalf("DNS %s: %q, want %s", name, got, addr)
	}
}

// metrics returns edge 0's /metrics page.
func metrics(t *testing.T, env *testenv.Env) string {
	t.Helper()
	resp, err := http.Get("http://" + env.Edge(0).Addrs().Admin + "/metrics")
	if err != nil {
		t.Fatalf("edge /metrics: %v", err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("edge /metrics: %v", err)
	}
	return string(b)
}

// logged reports whether a line of logs contains every one of subs.
func logged(logs string, subs ...string) bool {
	for l := range strings.Lines(logs) {
		ok := true
		for _, s := range subs {
			ok = ok && strings.Contains(l, s)
		}
		if ok {
			return true
		}
	}
	return false
}

// lockedBuffer is a bytes.Buffer safe for concurrent writers.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
