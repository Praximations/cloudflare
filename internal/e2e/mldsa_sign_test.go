package e2e

import (
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"fmt"
	"log/slog"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Praximations/cloudflare/internal/assemble"
	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/edge"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/rollout"
	"github.com/Praximations/cloudflare/internal/testenv"
)

// TestDualSignedConfigsEndToEnd runs the real control plane signing every
// config with an ed25519 and an ML-DSA-65 key (control.Options.Signers)
// and three edges polling it over HTTP, one per rollout step: edge 0
// requires both algorithms, edge 1 trusts both and requires ed25519 (it
// reports that mldsa65 can be required), edge 2 trusts the ed25519 key
// alone (an edge not yet configured for ML-DSA). All three serve the
// dual-signed configs. A config whose ML-DSA signature is stripped or
// replaced on the way to edge 0 is refused by it, naming mldsa65, though
// its ed25519 signature is valid: edge 0 keeps serving its config, and
// its rejection halts the rollout (every edge back on the stable
// revision). The next intact change applies everywhere once approved,
// and edge 0 restarts from its dual-signed last-known-good.
func TestDualSignedConfigsEndToEnd(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mk, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	ml, err := edgeconfig.NewMLDSA65Signer(mk)
	if err != nil {
		t.Fatal(err)
	}
	// Another ML-DSA-65 key, whose signatures stand in for a forged one.
	ok, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	forger, err := edgeconfig.NewMLDSA65Signer(ok)
	if err != nil {
		t.Fatal(err)
	}
	both := edgeconfig.NewKeys(pub)
	if _, err := both.Add(edgeconfig.AlgMLDSA65, mk.PublicKey()); err != nil {
		t.Fatal(err)
	}
	trust := []edgeconfig.Keys{both, both, edgeconfig.NewKeys(pub)}
	required := [][]string{{edgeconfig.AlgEd25519, edgeconfig.AlgMLDSA65}, nil, nil}

	tamper := &mlTamperer{id: ml.KeyID(), forger: forger}
	logs := &lockedBuffer{}
	env := testenv.Start(t, testenv.Options{
		Edges:       3,
		HTTPSync:    true,
		SigningKeys: []ed25519.PrivateKey{priv},
		Control:     func(o *control.Options) { o.Signers = []edgeconfig.Signer{ml} },
		Logger:      slog.New(slog.NewTextHandler(logs, nil)),
		Edge: func(i int, cfg *assemble.EdgeConfig) {
			cfg.TrustedKeys, cfg.RequiredSigAlgs = trust[i], slices.Clone(required[i])
			if i != 0 {
				return
			}
			tune := cfg.Tune
			cfg.Tune = func(o *edge.Options) {
				if tune != nil {
					tune(o)
				}
				o.Source = tamper.wrap(o.Source)
			}
		},
	})
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("platform logs:\n%s", logs.String())
		}
	})
	requirable := edge.AlarmSigAlgRequirablePrefix + edgeconfig.AlgMLDSA65

	zone, _ := env.CreateZone("pq.test", nil)
	_, rev := env.CreateRecord(zone.ID, model.Record{Name: "a", Type: "A", Content: "192.0.2.41"})
	env.WaitApplied(rev)
	for i := range 3 {
		if got := answers(env.DNS(i).Query("a.pq.test", dns.TypeA)); !slices.Equal(got, []string{"192.0.2.41"}) {
			t.Fatalf("edge %d DNS a.pq.test: %q", i, got)
		}
		if st := env.Edge(i).Status(); st.Rejected != nil {
			t.Fatalf("edge %d rejected %d: %s", i, st.Rejected.Rev, st.Error)
		}
	}
	env.Edge(0).WaitLKG(rev)
	env.Edge(1).WaitLKG(rev)
	lkg, err := configsync.ReadFile(filepath.Join(env.Edge(0).StateDir(), "lkg.json"))
	if err != nil || len(lkg.Signatures) != 2 || lkg.Signatures[1].Alg != edgeconfig.AlgMLDSA65 || lkg.Signatures[1].KeyID != ml.KeyID() {
		t.Fatalf("edge 0 last-known-good: %v %+v", err, lkg)
	}
	env.Eventually("edge 1 reports "+requirable, func() error {
		if got := trustAlarmsOf(env.Edge(1).Status()); !slices.Equal(got, []string{requirable}) {
			return fmt.Errorf("trust alarms %q", got)
		}
		return nil
	})
	for _, i := range []int{0, 2} {
		if got := trustAlarmsOf(env.Edge(i).Status()); len(got) != 0 {
			t.Fatalf("edge %d trust alarms %q", i, got)
		}
	}
	rs, err := env.Control.Service.RolloutStatus(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{edgeconfig.KeyID(pub), ml.KeyID()}; !slices.Equal(rs.SigningKeys, want) {
		t.Fatalf("rollout signing keys %v, want %v", rs.SigningKeys, want)
	}

	// A downgrade on edge 0's link: the ML-DSA signature stripped, then
	// replaced by another key's under the trusted key id. Edge 0 refuses
	// the revision, naming why, and keeps serving its config; its
	// rejection halts the rollout, so every edge returns to the stable
	// revision and the next change waits for approval.
	var stable uint64
	env.Eventually("the rollout completes", func() error {
		st := rolloutStatus(t, env)
		if st.Phase != rollout.PhaseComplete || st.Stable < rev {
			return fmt.Errorf("rollout %s, stable %d", st.Phase, st.Stable)
		}
		stable = st.Stable
		return nil
	})
	for _, mode := range []int32{tamperStrip, tamperForge} {
		tamper.mode.Store(mode)
		name := fmt.Sprintf("b%d", mode)
		r := env.Do("POST", "/api/v1/zones/"+zone.ID+"/dns_records", model.Record{Name: name, Type: "A", Content: "192.0.2.42"})
		if r.Status != http.StatusCreated && r.Status != http.StatusOK {
			t.Fatalf("POST record: %d %s", r.Status, r.Body)
		}
		bad := r.Rev
		if mode != tamperStrip {
			approveHeld(t, env, bad) // the change after a halt waits for approval
		}
		want := "no signature from a trusted key for " + edgeconfig.AlgMLDSA65
		if mode == tamperForge {
			want = "invalid signature by trusted key " + ml.KeyID()
		}
		env.Eventually(fmt.Sprintf("edge 0 refuses revision %d and the rollout halts (tamper mode %d)", bad, mode), func() error {
			if st := env.Edge(0).Status(); st.Rejected == nil || st.Rejected.Rev != bad || !strings.Contains(st.Error, want) {
				return fmt.Errorf("edge 0 rejected %v, error %q", st.Rejected, st.Error)
			}
			if st := rolloutStatus(t, env); st.Phase != rollout.PhaseHalted || !strings.Contains(st.Halt, want) || st.Stable != stable {
				return fmt.Errorf("rollout %s, stable %d, halt %q", st.Phase, st.Stable, st.Halt)
			}
			return nil
		})
		for i := range 3 {
			env.Eventually(fmt.Sprintf("edge %d runs the stable revision %d", i, stable), func() error {
				if got := env.Edge(i).Status().Applied.Rev; got != stable {
					return fmt.Errorf("it runs %d", got)
				}
				return nil
			})
			if got := answers(env.DNS(i).Query(name+".pq.test", dns.TypeA)); len(got) != 0 {
				t.Fatalf("edge %d serves the refused revision: %s.pq.test %q", i, name, got)
			}
			if got := answers(env.DNS(i).Query("a.pq.test", dns.TypeA)); !slices.Equal(got, []string{"192.0.2.41"}) {
				t.Fatalf("edge %d stopped serving the stable config: a.pq.test %q", i, got)
			}
		}
	}

	// Intact again: the next change, approved, applies everywhere.
	tamper.mode.Store(tamperOff)
	_, rev = env.CreateRecord(zone.ID, model.Record{Name: "c", Type: "A", Content: "192.0.2.43"})
	approveHeld(t, env, rev)
	env.WaitApplied(rev)
	for i := range 3 {
		env.Edge(i).WaitApplied(rev)
		if got := answers(env.DNS(i).Query("c.pq.test", dns.TypeA)); !slices.Equal(got, []string{"192.0.2.43"}) {
			t.Fatalf("edge %d after the downgrade: c.pq.test %q", i, got)
		}
	}
	env.Edge(0).WaitLKG(rev)

	// A restart requiring both algorithms reloads the dual-signed
	// last-known-good (no lkg_untrusted).
	env.RestartEdge(0)
	env.Edge(0).WaitApplied(rev)
	if code := ready(t, env, 0); code != http.StatusOK {
		t.Fatalf("edge 0 after a restart: /readyz %d", code)
	}
	if got := trustAlarmsOf(env.Edge(0).Status()); len(got) != 0 {
		t.Fatalf("edge 0 after a restart: trust alarms %q", got)
	}
}

// approveHeld waits until revision rev is held for approval (the first
// change after a halt) and approves it.
func approveHeld(t *testing.T, env *testenv.Env, rev uint64) {
	t.Helper()
	env.Eventually(fmt.Sprintf("revision %d is held for approval", rev), func() error {
		if st := rolloutStatus(t, env); st.Phase != rollout.PhaseHeld || st.Candidate != rev {
			return fmt.Errorf("rollout %s, candidate %d", st.Phase, st.Candidate)
		}
		return nil
	})
	env.Call("POST", "/api/v1/config/rollout/approve", map[string]any{"rev": rev}, nil)
}

// Tamper modes of mlTamperer.
const (
	tamperOff   int32 = iota
	tamperStrip       // remove the ML-DSA signature
	tamperForge       // replace it by another key's signature under its key id
)

// mlTamperer wraps an edge's config source and, by mode, strips or forges
// the ML-DSA-65 signature of key id on every config it delivers: what an
// attacker on the edge's control link who cannot forge ML-DSA would try.
// The ed25519 signature stays valid.
type mlTamperer struct {
	id     string
	forger edgeconfig.Signer
	mode   atomic.Int32
}

func (m *mlTamperer) wrap(s configsync.Source) configsync.Source {
	return tamperedSource{Source: s, m: m}
}

type tamperedSource struct {
	configsync.Source
	m *mlTamperer
}

func (s tamperedSource) Next(ctx context.Context, have configsync.Version) (*edgeconfig.Config, error) {
	c, err := s.Source.Next(ctx, have)
	if err != nil || c == nil {
		return c, err
	}
	mode := s.m.mode.Load()
	if mode == tamperOff {
		return c, nil
	}
	cp := *c
	cp.Signatures = slices.DeleteFunc(slices.Clone(c.Signatures), func(sig edgeconfig.Signature) bool { return sig.KeyID == s.m.id })
	if mode == tamperForge {
		forged := cp
		forged.Signatures = nil
		if err := edgeconfig.SignWith(&forged, s.m.forger); err != nil {
			return nil, err
		}
		sig := forged.Signatures[0]
		sig.KeyID = s.m.id
		cp.Signatures = append(cp.Signatures, sig)
	}
	return &cp, nil
}

// Flush and LastContact pass the HTTP source's through (the edge flushes
// its reports and raises "stale" from the last contact).
func (s tamperedSource) Flush(ctx context.Context) error {
	if f, ok := s.Source.(configsync.Flusher); ok {
		return f.Flush(ctx)
	}
	return nil
}

func (s tamperedSource) LastContact() time.Time {
	if cr, ok := s.Source.(configsync.ContactReporter); ok {
		return cr.LastContact()
	}
	return time.Now()
}
