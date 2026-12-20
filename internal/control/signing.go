package control

import (
	"bytes"
	"crypto/ed25519"
	"fmt"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// unsignedWarning is the ConfigStatus warning of a control plane without
// signing keys (signer.warnings).
const unsignedWarning = "configs are published unsigned: edges cannot verify them (unsigned_config)"

// signer signs every published config with every configured key
// (Options.SigningKeys, then Options.Signers), each an edgeconfig.Signer:
// with keys of two algorithms (ed25519 and ML-DSA-65) every config is
// dual-signed. Key material never appears in its errors or logs; keys are
// identified by their key id (edgeconfig.KeyIDFor of their public half).
type signer struct {
	signers []edgeconfig.Signer
	ids     []string
}

// newSigner validates and copies keys and more: each key must be a
// well-formed ed25519 private key (seed and public half agree); more are
// Signers of any registered algorithm (edgeconfig.NewMLDSA65Signer), after
// the ed25519 keys in signing order. No key may repeat, and there may be
// at most edgeconfig.MaxSignatures of them in all (edges examine no more).
func newSigner(keys []ed25519.PrivateKey, more ...edgeconfig.Signer) (signer, error) {
	if n := len(keys) + len(more); n > edgeconfig.MaxSignatures {
		return signer{}, fmt.Errorf("control: %d signing keys (SigningKeys and Signers), at most %d (edges examine no more signatures)", n, edgeconfig.MaxSignatures)
	}
	ss := make([]edgeconfig.Signer, 0, len(keys)+len(more))
	for i, k := range keys {
		if len(k) != ed25519.PrivateKeySize {
			return signer{}, fmt.Errorf("control: SigningKeys[%d] is not an ed25519 private key (%d bytes, want %d)", i, len(k), ed25519.PrivateKeySize)
		}
		priv := ed25519.NewKeyFromSeed(k.Seed())
		if !bytes.Equal(priv, k) {
			return signer{}, fmt.Errorf("control: SigningKeys[%d] is malformed (its public half does not match its seed)", i)
		}
		s, err := edgeconfig.NewEd25519Signer(priv)
		if err != nil {
			return signer{}, fmt.Errorf("control: SigningKeys[%d]: %w", i, err)
		}
		ss = append(ss, s)
	}
	return signerOf(append(ss, more...))
}

// signerOf validates signers of any registered algorithm: at most
// edgeconfig.MaxSignatures, each with the key id of its public key, none
// repeated. Errors name a signer by its index in ss, as SigningKeys[i]
// while i is within the ed25519 SigningKeys that newSigner put first.
func signerOf(ss []edgeconfig.Signer) (signer, error) {
	if len(ss) > edgeconfig.MaxSignatures {
		return signer{}, fmt.Errorf("control: %d SigningKeys, at most %d (edges examine no more signatures)", len(ss), edgeconfig.MaxSignatures)
	}
	var g signer
	for i, s := range ss {
		if s == nil {
			return signer{}, fmt.Errorf("control: SigningKeys[%d] is nil", i)
		}
		id, err := edgeconfig.KeyIDFor(s.Alg(), s.Public())
		if err != nil {
			return signer{}, fmt.Errorf("control: SigningKeys[%d]: %w", i, err)
		}
		if id != s.KeyID() {
			return signer{}, fmt.Errorf("control: SigningKeys[%d] reports key id %q, but its %s public key has id %s", i, s.KeyID(), s.Alg(), id)
		}
		for j, other := range g.ids {
			if other == id {
				return signer{}, fmt.Errorf("control: SigningKeys[%d] repeats SigningKeys[%d] (key %s)", i, j, id)
			}
		}
		g.signers = append(g.signers, s)
		g.ids = append(g.ids, id)
	}
	return g, nil
}

// sign replaces c's signatures with one by every key, over its final digest
// (edgeconfig.SignWith recomputes it). Without keys c is left unsigned. If
// any key fails to sign, the error stops the publish: a config missing
// one algorithm's signature would be refused by every edge that trusts it.
// The result is then checked with verify, as an edge trusting exactly the
// signing keys would check it, so a Signer whose signature its own public
// key does not verify (a faulty signer, a public key that is not its
// private key's) stops the publish too instead of reaching the edges.
func (g signer) sign(c *edgeconfig.Config) error {
	c.Signatures = nil
	for i, s := range g.signers {
		if err := edgeconfig.SignWith(c, s); err != nil {
			return fmt.Errorf("control: signing revision %d with key %s: %w", c.Rev, g.ids[i], err)
		}
	}
	if err := g.verify(c); err != nil {
		return fmt.Errorf("control: revision %d as signed does not verify with the signing keys: %w", c.Rev, err)
	}
	return nil
}

// verify checks c as an edge trusting exactly the signing keys would
// (edgeconfig.Verify): its digest matches its content, and it carries a
// valid signature for every algorithm of the signing keys, by any key of
// that algorithm (AND across algorithms, OR within one; an invalid
// signature by one of them is an error too). Without keys there is
// nothing to check against and every config passes. sign ends with it, and
// the saved rollout state file is checked with it before it is re-signed.
func (g signer) verify(c *edgeconfig.Config) error {
	if len(g.signers) == 0 {
		return nil
	}
	return edgeconfig.Verify(c, g.trust())
}

// trust returns the trust set of the signing keys' public halves.
func (g signer) trust() edgeconfig.Keys {
	keys := make(edgeconfig.Keys, len(g.signers))
	for i, s := range g.signers {
		keys[g.ids[i]] = edgeconfig.TrustedKey{Alg: s.Alg(), Pub: s.Public()}
	}
	return keys
}

// keyIDs returns the KeyIDs of the signing keys, in configuration order.
func (g signer) keyIDs() []string {
	return append([]string(nil), g.ids...)
}

// warnings returns the ConfigStatus warnings of the signing setup: one
// line whenever configs are published unsigned (no signing keys), whether
// or not an edge is known yet (edges, the number the Hub knows, no longer
// matters: an operator checking a fresh control plane before enrolling
// edges must see it too). An edge that trusts keys rejects every such
// config, and one that trusts none accepts whatever its control link
// serves (its unsigned_config alarm).
func (g signer) warnings(_ int) []string {
	if len(g.signers) == 0 {
		return []string{unsignedWarning}
	}
	return nil
}
