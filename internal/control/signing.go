package control

import (
	"bytes"
	"crypto/ed25519"
	"fmt"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// signer signs every published config with every configured key
// (Options.SigningKeys). Key material never appears in its errors or logs;
// keys are identified by edgeconfig.KeyID of their public half.
type signer struct {
	keys []ed25519.PrivateKey
	ids  []string
}

// newSigner validates and copies keys: each must be a well-formed ed25519
// private key (seed and public half agree), no key may repeat, and there
// may be at most edgeconfig.MaxSignatures of them (edges examine no more).
func newSigner(keys []ed25519.PrivateKey) (signer, error) {
	if len(keys) > edgeconfig.MaxSignatures {
		return signer{}, fmt.Errorf("control: %d SigningKeys, at most %d (edges examine no more signatures)", len(keys), edgeconfig.MaxSignatures)
	}
	var g signer
	for i, k := range keys {
		if len(k) != ed25519.PrivateKeySize {
			return signer{}, fmt.Errorf("control: SigningKeys[%d] is not an ed25519 private key (%d bytes, want %d)", i, len(k), ed25519.PrivateKeySize)
		}
		priv := ed25519.NewKeyFromSeed(k.Seed())
		if !bytes.Equal(priv, k) {
			return signer{}, fmt.Errorf("control: SigningKeys[%d] is malformed (its public half does not match its seed)", i)
		}
		id := edgeconfig.KeyID(priv.Public().(ed25519.PublicKey))
		for j, other := range g.ids {
			if other == id {
				return signer{}, fmt.Errorf("control: SigningKeys[%d] repeats SigningKeys[%d] (key %s)", i, j, id)
			}
		}
		g.keys = append(g.keys, priv)
		g.ids = append(g.ids, id)
	}
	return g, nil
}

// sign replaces c's signatures with one by every key, over its final digest
// (edgeconfig.Sign recomputes it). Without keys c is left unsigned.
func (g signer) sign(c *edgeconfig.Config) error {
	c.Signatures = nil
	for i, k := range g.keys {
		if err := edgeconfig.Sign(c, k); err != nil {
			return fmt.Errorf("control: signing revision %d with key %s: %w", c.Rev, g.ids[i], err)
		}
	}
	return nil
}

// verify checks that c's digest matches its content and that it carries a
// valid signature by at least one of the signing keys (edgeconfig.Verify:
// an invalid signature by one of them is an error too). Without keys there
// is nothing to check against and every config passes.
func (g signer) verify(c *edgeconfig.Config) error {
	if len(g.keys) == 0 {
		return nil
	}
	pubs := make([]ed25519.PublicKey, len(g.keys))
	for i, k := range g.keys {
		pubs[i] = k.Public().(ed25519.PublicKey)
	}
	return edgeconfig.Verify(c, edgeconfig.NewKeys(pubs...))
}

// keyIDs returns the KeyIDs of the signing keys, in configuration order.
func (g signer) keyIDs() []string {
	return append([]string(nil), g.ids...)
}
