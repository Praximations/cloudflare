package compile

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
)

// TestCompilePoolOriginCA: the bundle is copied into the compiled pool with
// its ID, the hex of the first 8 bytes of SHA-256(bundle): the same bundle
// always gets the same ID, another bundle another ID, none no ID.
func TestCompilePoolOriginCA(t *testing.T) {
	const bundleA = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
	const bundleB = "-----BEGIN CERTIFICATE-----\nBBBB\n-----END CERTIFICATE-----\n"
	pool := func(bundle string) *model.Pool {
		return &model.Pool{Name: "p", Origins: []model.Origin{{Name: "a", Address: "192.0.2.1"}}, OriginCAPEM: bundle}
	}
	sum := sha256.Sum256([]byte(bundleA))
	wantA := hex.EncodeToString(sum[:8])

	a1, err := compilePool("pl_a", pool(bundleA))
	if err != nil {
		t.Fatal(err)
	}
	a2, err := compilePool("pl_other", pool(bundleA))
	if err != nil {
		t.Fatal(err)
	}
	b, err := compilePool("pl_b", pool(bundleB))
	if err != nil {
		t.Fatal(err)
	}
	none, err := compilePool("pl_none", pool(""))
	if err != nil {
		t.Fatal(err)
	}
	switch {
	case a1.OriginCAPEM != bundleA || a1.OriginCAID != wantA:
		t.Fatalf("pool a: bundle %q id %q, want id %q", a1.OriginCAPEM, a1.OriginCAID, wantA)
	case a2.OriginCAID != a1.OriginCAID:
		t.Fatal("the same bundle got two IDs")
	case b.OriginCAID == a1.OriginCAID || len(b.OriginCAID) != 16:
		t.Fatalf("pool b: id %q", b.OriginCAID)
	case none.OriginCAPEM != "" || none.OriginCAID != "":
		t.Fatalf("pool without a bundle: %q %q", none.OriginCAPEM, none.OriginCAID)
	}
	if OriginCAID(bundleA) != wantA || OriginCAID("") != "" {
		t.Fatal("OriginCAID")
	}

	// A stored bundle over the size limit fails the compile (the save-time
	// check refuses it first).
	if _, err := compilePool("pl_big", pool(strings.Repeat("x", model.MaxOriginCABytes+1))); err == nil {
		t.Fatal("an oversize bundle compiled")
	}
}

// TestOriginCAFieldsBreakOlderEdges pins the compatibility fact the docs
// state: an edge built before origin_ca_pem/origin_ca_id existed does not
// ignore them, it rejects every config that carries a bundle, and only
// those. Such an edge drops the unknown fields when it decodes, and
// edgeconfig.Decode recomputes the digest from what it kept. The test
// plays that edge by deleting the two fields from the encoded config
// before decoding it. If Decode ever digests the bytes it received
// instead, this test fails, and the docs (and the upgrade rule "every
// edge first, then bundles") must change with it.
func TestOriginCAFieldsBreakOlderEdges(t *testing.T) {
	const bundle = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
	olderEdge := func(t *testing.T, pemText string) error {
		t.Helper()
		p, err := compilePool("pl_a", &model.Pool{Name: "p", Origins: []model.Origin{{Name: "a", Address: "192.0.2.1"}}, OriginCAPEM: pemText})
		if err != nil {
			t.Fatal(err)
		}
		c := edgeconfig.Empty()
		c.Pools = []edgeconfig.Pool{p}
		c.Digest = edgeconfig.ComputeDigest(c)
		var b bytes.Buffer
		if err := edgeconfig.Encode(&b, c); err != nil {
			t.Fatal(err)
		}
		if _, err := edgeconfig.Decode(bytes.NewReader(b.Bytes())); err != nil {
			t.Fatalf("a current edge refused the config: %v", err)
		}
		dec := json.NewDecoder(&b)
		dec.UseNumber()
		var raw map[string]any
		if err := dec.Decode(&raw); err != nil {
			t.Fatal(err)
		}
		for _, rp := range raw["pools"].([]any) {
			delete(rp.(map[string]any), "origin_ca_pem")
			delete(rp.(map[string]any), "origin_ca_id")
		}
		old, err := json.Marshal(raw)
		if err != nil {
			t.Fatal(err)
		}
		_, err = edgeconfig.Decode(bytes.NewReader(old))
		return err
	}
	if err := olderEdge(t, ""); err != nil {
		t.Fatalf("without a bundle an older edge refused the config: %v", err)
	}
	if err := olderEdge(t, bundle); err == nil || !strings.Contains(err.Error(), "digest mismatch") {
		t.Fatalf("with a bundle an older edge got %v, want a digest mismatch", err)
	}
}
