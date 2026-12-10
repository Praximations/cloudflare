package control

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/store"
)

// Node token rotation without stranding an edge (docs/ARCHITECTURE.md
// §6f). A node rotates its token with the current one (RotateNodeToken).
// If the answer is lost (a timeout, a crash before the edge saved it), the
// edge still holds only the token it rotated away from, so:
//
//   - The previous token keeps working (Authorize, and RotateNodeToken)
//     until the new token is first used, or for at most the rotate grace
//     (Options.NodeTokenRotateGrace, default 24h; never past the previous
//     token's own expiry), whichever comes first. Its first use (any
//     authorized poll, report, feed fetch or rotation with the new token)
//     ends the window at once, for good: the end is persisted.
//   - A rotation presenting the previous token while the window is open is
//     a retry: it answers the same identity (the same new token, issue and
//     expiry times), commits nothing and does not extend the window. The
//     new token is derived from the previous one and a random seed (HMAC),
//     so it can be recomputed from the token the retry presents without
//     the store ever holding a token, only digests and the seed.
//   - The window is persisted (kind tokenRotationKind, one record per node,
//     deleted when it ends), so a restarted control plane honours it: the
//     previous token still works and a retry still gets the same identity.
//
// A stolen previous token: on its own it authorizes only within the
// window, and it cannot start a rotation of its own (only the current
// token can). But a retry cannot tell the node from anyone else holding
// the previous token, and it answers the current token: so presenting a
// stolen previous token while the window is open yields the node's live
// identity, which outlives the window (until its own expiry, and it can
// rotate on), and the thief can then rotate first and lock the node out.
// Within the window, theft of the previous token is as bad as theft of
// the current one. The window normally lasts until the edge's next poll
// (seconds), and up to the grace only while the answer stays lost.
// Binding a retry to the requester (a random request ID the edge saves
// with its identity before asking, sent in configsync.RotateRequest and
// mixed into the derivation) would close this; it needs a protocol
// change. An admin rotation (RotateNodeTokenAdmin), disabling the node or
// deleting it ends the window at once, and revokes what a thief obtained.

// Rotation defaults.
const (
	defaultNodeTokenRotateGrace = 24 * time.Hour
	// tokenRotationKind is the store kind of the rotation records:
	// control-plane state, never compiled or exposed through the API.
	tokenRotationKind = "node_token_rotations"
	// rotationLabel separates the derivation of rotated tokens from any
	// other use of a node token as a key.
	rotationLabel = "platform node token rotation v1\x00"
)

// tokenRotation is the record of a node's last rotation (ID = node ID),
// kept while the previous token is still accepted.
type tokenRotation struct {
	model.Meta
	PrevSHA256 string    `json:"prev_sha256"` // hex SHA-256 of the token rotated away from
	PrevUntil  time.Time `json:"prev_until"`  // the previous token is accepted before this
	NewSHA256  string    `json:"new_sha256"`  // hex SHA-256 of the token issued
	Seed       string    `json:"seed"`        // derivation seed of the new token (not a secret by itself)
	IssuedAt   time.Time `json:"issued_at"`   // issue time of the new token
}

func (r *tokenRotation) ScopeID() string { return "" }

func (r *tokenRotation) Validate() error {
	ve := &model.ValidationError{}
	if r.ID == "" {
		ve.Add("id", "required")
	}
	if r.PrevSHA256 == "" || r.NewSHA256 == "" || r.Seed == "" {
		ve.Add("", "digests and seed are required")
	}
	return ve.Err()
}

// rotatedToken derives the token a rotation issues from the token it
// rotates away from, the node and the rotation's seed.
func rotatedToken(prev, nodeID, seed string) string {
	m := hmac.New(sha256.New, []byte(prev))
	m.Write([]byte(rotationLabel))
	m.Write([]byte(nodeID))
	m.Write([]byte{0})
	m.Write([]byte(seed))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// getRotation returns node id's rotation record, or nil.
func getRotation(tx store.Tx, id string) (*tokenRotation, error) {
	r, err := store.Get[*tokenRotation](tx, tokenRotationKind, id)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	return r, err
}

// putRotation creates or replaces node r.ID's rotation record.
func putRotation(tx store.Tx, r *tokenRotation) error {
	cur, err := getRotation(tx, r.ID)
	if err != nil {
		return err
	}
	if cur == nil {
		return store.Create(tx, tokenRotationKind, r)
	}
	r.Version = 0 // unconditional
	return store.Update(tx, tokenRotationKind, r)
}

// deleteRotation deletes node id's rotation record, if any.
func deleteRotation(tx store.Tx, id string) error {
	err := store.Delete(tx, tokenRotationKind, id, 0)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	return err
}

// listRotations returns every rotation record by node ID.
func listRotations(tx store.Tx) (map[string]*tokenRotation, error) {
	rs, err := store.List[*tokenRotation](tx, tokenRotationKind, "")
	if err != nil {
		return nil, err
	}
	out := make(map[string]*tokenRotation, len(rs))
	for _, r := range rs {
		out[r.ID] = r
	}
	return out, nil
}

// withRotation adds r's open window to e, a node's entry: only if r
// rotated to the entry's token (not if a later admin rotation replaced
// it) and the node may authenticate (not disabled).
func withRotation(e authEntry, r *tokenRotation) authEntry {
	if r == nil || !e.ok {
		return e
	}
	next, err := hex.DecodeString(r.NewSHA256)
	if err != nil || !bytes.Equal(next, e.sum[:]) {
		return e
	}
	b, err := hex.DecodeString(r.PrevSHA256)
	if err != nil || len(b) != sha256.Size {
		return e
	}
	copy(e.prevSum[:], b)
	e.prevUntil = r.PrevUntil
	return e
}

// tokenMatch reports whether token is node edgeID's current unexpired
// token (cur) or its previous one within the open rotation window (prev),
// from the auth index (loaded first if needed), in constant time. It
// changes nothing.
func (s *Service) tokenMatch(token, edgeID string) (cur, prev bool, e authEntry) {
	if s == nil || token == "" || len(token) > configsync.MaxTokenLen {
		return false, false, authEntry{}
	}
	f := s.fleet
	if !f.authReady() {
		ctx, cancel := context.WithTimeout(context.Background(), authLoadTimeout)
		err := s.loadAuth(ctx)
		cancel()
		if err != nil {
			s.log.Error("node auth index unavailable; refusing edge", "err", err)
			return false, false, authEntry{}
		}
	}
	sum := sha256.Sum256([]byte(token))
	f.authMu.RLock()
	e, found := f.auth[edgeID]
	f.authMu.RUnlock()
	now := s.now()
	matchCur := subtle.ConstantTimeCompare(sum[:], e.sum[:]) == 1
	matchPrev := subtle.ConstantTimeCompare(sum[:], e.prevSum[:]) == 1
	ok := found && e.ok
	return ok && matchCur && now.Before(e.expires), ok && matchPrev && !e.prevUntil.IsZero() && now.Before(e.prevUntil), e
}

// finishRotation ends node id's rotation window after its new token
// (digest sum) was used: the previous token is refused from now on, here
// at once and, once the record's deletion commits, after a restart too.
func (s *Service) finishRotation(id string, sum [sha256.Size]byte) {
	f := s.fleet
	f.writeMu.Lock()
	defer f.writeMu.Unlock()
	f.authMu.Lock()
	e, ok := f.auth[id]
	if !ok || e.sum != sum || e.prevUntil.IsZero() {
		f.authMu.Unlock()
		return // already finished, or the token changed meanwhile
	}
	e.prevSum, e.prevUntil = [sha256.Size]byte{}, time.Time{}
	f.auth[id] = e
	f.authMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), authLoadTimeout)
	defer cancel()
	newHex := hex.EncodeToString(sum[:])
	_, err := s.store.Update(ctx, func(tx store.Tx) error {
		r, err := getRotation(tx, id)
		if err != nil || r == nil || r.NewSHA256 != newHex {
			return err
		}
		return deleteRotation(tx, id)
	})
	if err != nil {
		// Refused here already; a restart before a later write would accept
		// the previous token again until the window's end.
		s.log.Error("node token rotation: recording that the new token is in use failed", "node_id", id, "err", err)
		return
	}
	s.log.Info("node token rotation complete: the previous token is no longer accepted", "node_id", id)
}
