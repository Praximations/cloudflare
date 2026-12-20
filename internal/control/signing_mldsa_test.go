package control

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/store"
)

// mldsaSigner returns the edgeconfig Signer of a new ML-DSA-65 key.
func mldsaSigner(t *testing.T) edgeconfig.Signer {
	t.Helper()
	k, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	s, err := edgeconfig.NewMLDSA65Signer(k)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// bothRequired is the trust policy of an edge trusting pub and ml and
// requiring both algorithms (rollout step c).
func bothRequired(t *testing.T, pub ed25519.PublicKey, ml edgeconfig.Signer) edgeconfig.TrustPolicy {
	t.Helper()
	keys := edgeconfig.NewKeys(pub)
	if _, err := keys.Add(ml.Alg(), ml.Public()); err != nil {
		t.Fatal(err)
	}
	p, err := edgeconfig.NewTrustPolicy(keys, []string{edgeconfig.AlgMLDSA65})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// With an ed25519 key (SigningKeys) and an ML-DSA-65 key (Signers) every
// published config carries both signatures, ed25519 first, and an edge
// requiring both algorithms accepts it, and so does an edge trusting the
// ed25519 key alone; RolloutState lists both key ids (rollout step a).
func TestPublishDualSigned(t *testing.T) {
	ctx := context.Background()
	pub, priv, _ := ed25519.GenerateKey(nil)
	ml := mldsaSigner(t)
	e := newEnv(t, func(o *Options) { o.SigningKeys = []ed25519.PrivateKey{priv}; o.Signers = []edgeconfig.Signer{ml} })
	e.run(t)
	_, rev, err := e.svc.CreateZone(ctx, "example.com", noAutoCert())
	if err != nil {
		t.Fatal(err)
	}
	cfg := e.waitPublished(t, rev)
	if len(cfg.Signatures) != 2 || cfg.Signatures[0].Alg != edgeconfig.AlgEd25519 || cfg.Signatures[1].Alg != edgeconfig.AlgMLDSA65 ||
		cfg.Signatures[1].KeyID != ml.KeyID() {
		t.Fatalf("signatures %+v", cfg.Signatures)
	}
	if _, err := bothRequired(t, pub, ml).Verify(cfg); err != nil {
		t.Fatalf("an edge requiring both rejects the published config: %v", err)
	}
	if err := edgeconfig.Verify(cfg, edgeconfig.NewKeys(pub)); err != nil {
		t.Fatalf("an edge trusting ed25519 only rejects it: %v", err)
	}
	st := e.svc.rolloutState()
	if want := []string{edgeconfig.KeyID(pub), ml.KeyID()}; !slices.Equal(st.SigningKeys, want) {
		t.Fatalf("RolloutState.SigningKeys %v, want %v", st.SigningKeys, want)
	}
	cs, err := e.svc.ConfigStatus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(cs.Warnings, unsignedWarning) {
		t.Fatal("dual-signing control plane warns of unsigned configs")
	}

	// An ML-DSA-65 key alone signs too (no unsigned warning).
	ml2 := newEnv(t, func(o *Options) { o.Signers = []edgeconfig.Signer{mldsaSigner(t)} })
	ml2.run(t)
	_, rev, err = ml2.svc.CreateZone(ctx, "example.org", noAutoCert())
	if err != nil {
		t.Fatal(err)
	}
	if c := ml2.waitPublished(t, rev); len(c.Signatures) != 1 || c.Signatures[0].Alg != edgeconfig.AlgMLDSA65 {
		t.Fatalf("ML-DSA-only signatures %+v", c.Signatures)
	}
}

// newSigner counts SigningKeys and Signers together against
// edgeconfig.MaxSignatures and refuses a repeated or nil Signer.
func TestNewSignerWithSigners(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	ml := mldsaSigner(t)
	g, err := newSigner([]ed25519.PrivateKey{priv}, ml)
	if err != nil || len(g.keyIDs()) != 2 || g.keyIDs()[1] != ml.KeyID() {
		t.Fatalf("newSigner = %v, %v", g.keyIDs(), err)
	}
	if !slices.Equal(g.trust().Algorithms(), []string{edgeconfig.AlgEd25519, edgeconfig.AlgMLDSA65}) {
		t.Fatalf("algorithms %v", g.trust().Algorithms())
	}
	eds := make([]ed25519.PrivateKey, edgeconfig.MaxSignatures)
	for i := range eds {
		_, eds[i], _ = ed25519.GenerateKey(nil)
	}
	if _, err := newSigner(eds, ml); err == nil || !strings.Contains(err.Error(), "SigningKeys and Signers") {
		t.Fatalf("%d keys: %v", len(eds)+1, err)
	}
	if _, err := newSigner(nil, ml, ml); err == nil || !strings.Contains(err.Error(), "repeats") {
		t.Fatalf("repeated ML-DSA signer: %v", err)
	}
	if _, err := newSigner([]ed25519.PrivateKey{priv}, nil); err == nil {
		t.Fatal("nil Signer accepted")
	}
	if _, err := New(Options{Store: store.NewMemory(), Signers: []edgeconfig.Signer{ml, ml}}); err == nil {
		t.Fatal("New accepted a repeated Signer")
	}
}

// contextlessSigner is an ML-DSA-65 signer that forgets the context
// string: its signatures are valid ML-DSA signatures by its key, but not
// config signatures.
type contextlessSigner struct {
	edgeconfig.Signer
	priv *mldsa.PrivateKey
}

func (s contextlessSigner) Sign(msg []byte) ([]byte, error) { return s.priv.Sign(nil, msg, nil) }

// otherMLPublic signs with its embedded key but reports another ML-DSA
// key's public half (and that key's id).
type otherMLPublic struct {
	edgeconfig.Signer
	other edgeconfig.Signer
}

func (s otherMLPublic) Public() crypto.PublicKey { return s.other.Public() }
func (s otherMLPublic) KeyID() string            { return s.other.KeyID() }

// The pre-publish self-check verifies every algorithm's signature: an
// ML-DSA signer whose signature its own public key does not verify as a
// config signature (no context string, another key's public half) stops
// the publish, though the ed25519 signature is valid; no edge requiring
// ML-DSA would accept the config.
func TestPublishRefusesBadMLDSASignatures(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	k, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	ml, err := edgeconfig.NewMLDSA65Signer(k)
	if err != nil {
		t.Fatal(err)
	}
	other := mldsaSigner(t)
	for _, tc := range []struct {
		name string
		s    edgeconfig.Signer
		bad  string
	}{
		{"no context string", contextlessSigner{ml, k}, ml.KeyID()},
		{"public key of another key", otherMLPublic{ml, other}, other.KeyID()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g, err := newSigner([]ed25519.PrivateKey{priv}, tc.s)
			if err != nil {
				t.Fatalf("newSigner: %v", err)
			}
			want := "invalid signature by trusted key " + tc.bad
			c := edgeconfig.Empty()
			c.Epoch, c.Rev = "e", 3
			if err := g.sign(c); err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("sign = %v, want an error containing %q", err, want)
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
				t.Fatalf("publish: last error %q, current %v", cs.LastError, e.hub.Current() != nil)
			}
		})
	}
}

// The publish size limit (MaxConfigBytes) counts the signatures: a config
// that fits signed with ed25519 alone but not with its ML-DSA-65
// signature too is not published (edges could not decode one over
// edgeconfig.MaxEncodedSize), and the error gives the size.
func TestConfigSizeLimitCountsMLDSASignature(t *testing.T) {
	ctx := context.Background()
	_, priv, _ := ed25519.GenerateKey(nil)
	size := func(c *edgeconfig.Config) int64 {
		var buf bytes.Buffer
		if err := edgeconfig.Encode(&buf, c); err != nil {
			t.Fatal(err)
		}
		return int64(buf.Len())
	}
	ed := newEnv(t, func(o *Options) { o.SigningKeys = []ed25519.PrivateKey{priv} })
	ed.run(t)
	_, rev, err := ed.svc.CreateZone(ctx, "example.com", noAutoCert())
	if err != nil {
		t.Fatal(err)
	}
	edSize := size(ed.waitPublished(t, rev))
	limit := edSize + 2048 // room for ed25519, not for 4.4 KB more

	dual := newEnv(t, func(o *Options) {
		o.SigningKeys, o.Signers, o.MaxConfigBytes = []ed25519.PrivateKey{priv}, []edgeconfig.Signer{mldsaSigner(t)}, limit
	})
	dual.run(t)
	if _, _, err := dual.svc.CreateZone(ctx, "example.com", noAutoCert()); err != nil {
		t.Fatal(err)
	}
	var st ConfigStatus
	waitFor(t, 5*time.Second, "publish error", func() bool {
		st, err = dual.svc.ConfigStatus(ctx)
		return err == nil && st.LastError != ""
	})
	if !strings.Contains(st.LastError, "over the publish limit") || dual.hub.Current() != nil && dual.hub.Current().Rev >= uint64(rev) {
		t.Fatalf("dual-signed config over the limit: last error %q", st.LastError)
	}
	same := newEnv(t, func(o *Options) { o.SigningKeys, o.MaxConfigBytes = []ed25519.PrivateKey{priv}, limit })
	same.run(t)
	_, rev, err = same.svc.CreateZone(ctx, "example.com", noAutoCert())
	if err != nil {
		t.Fatal(err)
	}
	if c := same.waitPublished(t, rev); size(c) > limit {
		t.Fatalf("ed25519-only config %d bytes over the limit %d", size(c), limit)
	}
}

// The saved stable config across the restarts of the rollout order: a
// control plane that adds the ML-DSA key cannot use the file it wrote
// with ed25519 alone (the edges' reports decide the stable revision, as
// Options.Signers documents); once dual-signed, the file is used at the
// next restart, also by a control plane that drops the ML-DSA key again
// (re-signed with ed25519 alone).
func TestRolloutFileAcrossDualSign(t *testing.T) {
	file := filepath.Join(t.TempDir(), "rollout.json")
	st := store.NewMemory()
	t.Cleanup(func() { st.Close() })
	_, priv, _ := ed25519.GenerateKey(nil)
	ml := mldsaSigner(t)
	edOnly := func(o *Options) { o.RolloutStateFile = file; o.SigningKeys = []ed25519.PrivateKey{priv} }
	dual := func(o *Options) { edOnly(o); o.Signers = []edgeconfig.Signer{ml} }

	a := newRolloutEnv(t, st, edOnly)
	a.zone(t, "example.com")
	s1 := a.publish(t)
	a.report(t, "edge-1", "", s1.Rev)
	a.tick()

	// A restart as Run does it: the report round, then the first publish
	// (the latest revision, compiled and signed with the current keys).
	// It returns the state at the end of the round too.
	restart := func(mod func(*Options)) (*rolloutEnv, RolloutState) {
		e := newRolloutEnv(t, st, mod)
		e.report(t, "edge-1", "", s1.Rev)
		if tm := e.svc.rolloutStart(); tm != nil {
			tm.Stop()
		}
		e.endRound()
		round := e.state()
		e.svc.publish(context.Background())
		e.tick()
		return e, round
	}
	b, round := restart(dual)
	if round.Restored != RestoredFromEdges || round.Stable != s1.Rev || !strings.Contains(round.PersistError, edgeconfig.AlgMLDSA65) {
		t.Fatalf("restart adding ML-DSA: restored %q, stable %d, persist error %q; want from the edges, %d, naming %s",
			round.Restored, round.Stable, round.PersistError, s1.Rev, edgeconfig.AlgMLDSA65)
	}
	if s := b.state(); s.KeysSince != s1.Rev || s.PersistError != "" {
		t.Fatalf("keys_since %d, want %d (the revision compiled with both keys); persist error %q", s.KeysSince, s1.Rev, s.PersistError)
	}

	c, _ := restart(dual)
	if s := c.state(); s.Restored != RestoredFromFile {
		t.Fatalf("restart with the same keys: %+v", s)
	}
	cur := c.hub.Retained(configsync.Of(s1))
	if cur == nil || len(cur.Signatures) != 2 {
		t.Fatalf("restored config signatures: %+v", cur)
	}
	d, _ := restart(edOnly)
	if s := d.state(); s.Restored != RestoredFromFile {
		t.Fatalf("restart dropping the ML-DSA key: %+v", s)
	}
}
