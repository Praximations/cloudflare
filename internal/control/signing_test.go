package control

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/store"
)

// otherAlg is a second signature algorithm this build does not register:
// it stands for a configured algorithm (ML-DSA, later) that the signer
// set includes.
const otherAlg = "test-second-alg"

// fakeSigner is an edgeconfig.Signer of otherAlg.
type fakeSigner struct{}

func (fakeSigner) Alg() string                 { return otherAlg }
func (fakeSigner) KeyID() string               { return "0b0b0b0b0b0b0b0b" }
func (fakeSigner) Public() crypto.PublicKey    { return []byte("second public key") }
func (fakeSigner) Sign([]byte) ([]byte, error) { return []byte("signature"), nil }

// twoAlgSigner returns a signer set holding the ed25519 key priv and a
// fakeSigner, built directly (signerOf refuses an unregistered
// algorithm): the state of a control plane configured with two
// algorithms.
func twoAlgSigner(t *testing.T, priv ed25519.PrivateKey) signer {
	t.Helper()
	ed, err := edgeconfig.NewEd25519Signer(priv)
	if err != nil {
		t.Fatal(err)
	}
	return signer{signers: []edgeconfig.Signer{ed, fakeSigner{}}, ids: []string{ed.KeyID(), fakeSigner{}.KeyID()}}
}

// The signer's own check is edgeconfig.Verify with its keys' trust set:
// a config without a valid signature for one of its algorithms is
// refused, naming it; and sign refuses to produce a config that misses
// one.
func TestSignerRequiresEveryAlgorithm(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	edOnly, err := newSigner([]ed25519.PrivateKey{priv})
	if err != nil {
		t.Fatal(err)
	}
	c := edgeconfig.Empty()
	c.Epoch, c.Rev = "e", 3
	if err := edOnly.sign(c); err != nil {
		t.Fatal(err)
	}
	if err := edOnly.verify(c); err != nil {
		t.Fatalf("ed25519 signer, ed25519 signature: %v", err)
	}

	both := twoAlgSigner(t, priv)
	if got := both.trust().Algorithms(); !slices.Equal(got, []string{edgeconfig.AlgEd25519, otherAlg}) {
		t.Fatalf("trust set algorithms %v", got)
	}
	err = both.verify(c)
	if !errors.Is(err, edgeconfig.ErrUnsigned) || !strings.Contains(err.Error(), otherAlg) {
		t.Fatalf("config without the second algorithm's signature: %v", err)
	}
	signed := *c
	if err := both.sign(&signed); err == nil || !strings.Contains(err.Error(), fakeSigner{}.KeyID()) {
		t.Fatalf("sign with a signer edges cannot verify: %v", err)
	}
}

// A saved stable config that lacks the signature of one of the control
// plane's algorithms is not published at a restart (the edges' reports
// decide the stable revision instead), while the same file is restored
// under the ed25519 key alone.
func TestRolloutFileNeedsEveryAlgorithm(t *testing.T) {
	file := filepath.Join(t.TempDir(), "rollout.json")
	st := store.NewMemory()
	t.Cleanup(func() { st.Close() })
	_, priv, _ := ed25519.GenerateKey(nil)
	opts := func(o *Options) { o.RolloutStateFile = file; o.SigningKeys = []ed25519.PrivateKey{priv} }

	a := newRolloutEnv(t, st, opts)
	a.zone(t, "example.com")
	s1 := a.publish(t)
	a.report(t, "edge-1", "", s1.Rev)
	a.tick()

	restart := func(g *signer) *rolloutEnv {
		e := newRolloutEnv(t, st, opts)
		if g != nil {
			e.svc.signer = *g
		}
		e.report(t, "edge-1", "", s1.Rev)
		if tm := e.svc.rolloutStart(); tm != nil {
			tm.Stop()
		}
		return e
	}
	same := restart(nil)
	if same.hub.Retained(configsync.Of(s1)) == nil {
		t.Fatal("the saved stable config was not published")
	}
	same.endRound()
	if s := same.state(); s.Restored != RestoredFromFile {
		t.Fatalf("restart with the same key: %+v", s)
	}

	g := twoAlgSigner(t, priv)
	two := restart(&g)
	if s := two.state(); s.Restored == RestoredFromFile || !strings.Contains(s.PersistError, otherAlg) {
		t.Fatalf("a saved config without the second algorithm's signature was used: %+v", s)
	}
	if two.hub.Retained(configsync.Of(s1)) != nil {
		t.Fatal("the saved stable config was published")
	}
	// Compiled configs are refused too: the second algorithm cannot sign.
	two.svc.publish(context.Background())
	if cs, _ := two.svc.ConfigStatus(context.Background()); !strings.Contains(cs.LastError, fakeSigner{}.KeyID()) || two.hub.Current() != nil {
		t.Fatalf("publish with a signer that cannot sign: last error %q", cs.LastError)
	}
}

func TestSignerOf(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	ed, _ := edgeconfig.NewEd25519Signer(priv)
	g, err := signerOf([]edgeconfig.Signer{ed})
	if err != nil || !slices.Equal(g.keyIDs(), []string{edgeconfig.KeyID(priv.Public().(ed25519.PublicKey))}) {
		t.Fatalf("signerOf = %v, %v", g.keyIDs(), err)
	}
	for name, ss := range map[string][]edgeconfig.Signer{
		"nil":                    {nil},
		"unregistered algorithm": {fakeSigner{}},
		"repeated":               {ed, ed},
		"wrong key id":           {wrongID{ed}},
	} {
		if _, err := signerOf(ss); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// wrongID reports another key id than its key's.
type wrongID struct{ edgeconfig.Signer }

func (wrongID) KeyID() string { return "ffffffffffffffff" }

// ConfigStatus warns whenever configs are published unsigned (PD-sig-
// trust-2): before any edge polls as well as once edges take them; never
// with signing keys. (It used to wait for the first edge, so a fresh
// control plane checked before enrolling edges did not say it.)
func TestConfigStatusUnsignedWarning(t *testing.T) {
	ctx := context.Background()
	_, priv, _ := ed25519.GenerateKey(nil)
	for _, tc := range []struct {
		name string
		keys []ed25519.PrivateKey
		want bool
	}{
		{"unsigned", nil, true},
		{"signed", []ed25519.PrivateKey{priv}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, func(o *Options) { o.SigningKeys = tc.keys })
			e.run(t)
			has := func() bool {
				st, err := e.svc.ConfigStatus(ctx)
				if err != nil {
					t.Fatal(err)
				}
				return slices.Contains(st.Warnings, unsignedWarning)
			}
			if got := has(); got != tc.want {
				t.Fatalf("warning %v before any edge, want %v", got, tc.want)
			}
			if err := e.hub.Report(ctx, configsync.Status{EdgeID: "edge-1"}); err != nil {
				t.Fatal(err)
			}
			if got := has(); got != tc.want {
				t.Fatalf("warning %v with an edge, want %v", got, tc.want)
			}
		})
	}
}

// badSignature is a Signer of a registered algorithm that signs wrongly:
// its signatures do not verify with its public key.
type badSignature struct{ edgeconfig.Signer }

func (badSignature) Sign([]byte) ([]byte, error) { return make([]byte, ed25519.SignatureSize), nil }

// otherPublic signs with its embedded key but reports another key's public
// half (and that key's id).
type otherPublic struct {
	edgeconfig.Signer
	pub ed25519.PublicKey
}

func (s otherPublic) Public() crypto.PublicKey { return s.pub }
func (s otherPublic) KeyID() string            { return edgeconfig.KeyID(s.pub) }

// A signer whose signature its own public key does not verify passes
// signerOf's checks (algorithm, key id, no repeats) but stops the publish:
// the control plane never hands edges a config that every edge trusting
// that key would reject (invalid signature by a trusted key).
func TestPublishRefusesSignaturesItsKeysDoNotVerify(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	_, priv2, _ := ed25519.GenerateKey(nil)
	otherPub, _, _ := ed25519.GenerateKey(nil)
	ed, err := edgeconfig.NewEd25519Signer(priv)
	if err != nil {
		t.Fatal(err)
	}
	ed2, err := edgeconfig.NewEd25519Signer(priv2)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		signers []edgeconfig.Signer
		bad     string // key id of the signature that does not verify
	}{
		{"invalid signature", []edgeconfig.Signer{badSignature{ed}}, ed.KeyID()},
		{"public key of another key", []edgeconfig.Signer{otherPublic{ed, otherPub}}, edgeconfig.KeyID(otherPub)},
		{"one of two keys signs wrongly", []edgeconfig.Signer{ed2, badSignature{ed}}, ed.KeyID()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g, err := signerOf(tc.signers)
			if err != nil {
				t.Fatalf("signerOf: %v", err)
			}
			want := "invalid signature by trusted key " + tc.bad
			c := edgeconfig.Empty()
			c.Epoch, c.Rev = "e", 3
			if err := g.sign(c); err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("sign = %v, want an error containing %q", err, want)
			}

			e := newRolloutEnv(t, nil)
			e.svc.signer = g
			e.zone(t, "example.com")
			e.svc.publish(context.Background())
			cs, err := e.svc.ConfigStatus(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(cs.LastError, want) || e.hub.Current() != nil {
				t.Fatalf("publish with a signer its key does not verify: last error %q, current %v", cs.LastError, e.hub.Current() != nil)
			}
		})
	}
}

// withoutUnsigned returns ws without the unsigned_config warning, which a
// control plane without signing keys always shows: it fails the test
// unless ws holds it exactly once.
func withoutUnsigned(t *testing.T, ws []string) []string {
	t.Helper()
	out := slices.DeleteFunc(slices.Clone(ws), func(w string) bool { return w == unsignedWarning })
	if len(out) != len(ws)-1 {
		t.Fatalf("warnings %q, want the unsigned_config warning exactly once", ws)
	}
	return out
}
