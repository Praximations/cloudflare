package compile

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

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
