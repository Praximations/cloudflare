package control

import (
	"context"
	"encoding/hex"
	"errors"
	"maps"
	"strings"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/store"
)

// ---- join tokens --------------------------------------------------------------

// CreateJoinToken creates a join token valid for ttl (0: 1h; at most 7
// days) and maxUses enrollments (0: 1; at most 1000). Nodes enrolling with
// it take defaults where their request leaves placement empty. It returns
// the plaintext token "<id>.<secret>", which is not stored and cannot be
// shown again, and the redacted token.
func (s *Service) CreateJoinToken(ctx context.Context, desc string, ttl time.Duration, maxUses int, defaults model.NodeDefaults) (string, *model.JoinToken, model.Rev, error) {
	if ttl == 0 {
		ttl = defaultJoinTokenTTL
	}
	if ttl < 0 || ttl > maxJoinTokenTTL {
		return "", nil, 0, model.Invalid("ttl", "must be positive and at most %s", maxJoinTokenTTL)
	}
	if maxUses == 0 {
		maxUses = defaultJoinTokenUses
	}
	secret, err := s.fleet.newSecret()
	if err != nil {
		return "", nil, 0, err
	}
	now := s.now()
	defaults.Normalize()
	defaults.Labels = maps.Clone(defaults.Labels)
	jt := &model.JoinToken{
		Meta:         model.Meta{ID: model.NewID(model.PrefixJoinToken)},
		Description:  strings.TrimSpace(desc),
		SecretSHA256: sha256Hex(secret),
		ExpiresAt:    now.Add(ttl),
		MaxUses:      maxUses,
		Defaults:     defaults,
	}
	if err := jt.Validate(); err != nil {
		return "", nil, 0, err
	}
	rev, err := s.store.Update(ctx, func(tx store.Tx) error {
		if err := makeRoomForJoinToken(tx, now, s.fleet.maxJoinTokens); err != nil {
			return err
		}
		return store.Create(tx, model.KindJoinToken, jt)
	})
	if err != nil {
		return "", nil, 0, err
	}
	s.log.Info("join token created", "join_token_id", jt.ID, "expires_at", jt.ExpiresAt, "max_uses", jt.MaxUses)
	return jt.ID + "." + secret, jt.Redacted(), rev, nil
}

// makeRoomForJoinToken keeps the stored join tokens under limit by deleting
// tokens that can no longer be used (expired or used up).
func makeRoomForJoinToken(tx store.Tx, now time.Time, limit int) error {
	tokens, err := store.List[*model.JoinToken](tx, model.KindJoinToken, "")
	if err != nil || len(tokens) < limit {
		return err
	}
	left := len(tokens)
	for _, t := range tokens {
		if !t.Usable(now) {
			if err := store.Delete(tx, model.KindJoinToken, t.ID, 0); err != nil {
				return err
			}
			left--
		}
	}
	if left >= limit {
		return model.Invalid("", "there are %d usable join tokens (the limit); delete some first", left)
	}
	return nil
}

// ListJoinTokens returns every join token (redacted), ordered by ID.
func (s *Service) ListJoinTokens(ctx context.Context) ([]*model.JoinToken, error) {
	var out []*model.JoinToken
	err := s.store.View(ctx, func(tx store.Tx) error {
		tokens, err := store.List[*model.JoinToken](tx, model.KindJoinToken, "")
		for _, t := range tokens {
			out = append(out, t.Redacted())
		}
		return err
	})
	return out, err
}

// GetJoinToken returns join token id (redacted).
func (s *Service) GetJoinToken(ctx context.Context, id string) (*model.JoinToken, error) {
	var out *model.JoinToken
	err := s.store.View(ctx, func(tx store.Tx) error {
		t, err := store.Get[*model.JoinToken](tx, model.KindJoinToken, id)
		if err == nil {
			out = t.Redacted()
		}
		return err
	})
	return out, err
}

// DeleteJoinToken revokes join token id. Nodes it enrolled are unaffected.
// version, if not 0, must match the token's version (If-Match).
func (s *Service) DeleteJoinToken(ctx context.Context, id string, version uint64) (model.Rev, error) {
	return s.store.Update(ctx, func(tx store.Tx) error {
		jt, err := store.Get[*model.JoinToken](tx, model.KindJoinToken, id)
		if err != nil {
			return err
		}
		if err := checkVersion(version, jt.Version); err != nil {
			return err
		}
		return store.Delete(tx, model.KindJoinToken, id, jt.Version)
	})
}

// parseJoinToken splits "<id>.<secret>". It reports false for anything
// that cannot be a join token.
func parseJoinToken(s string) (id, secret string, ok bool) {
	if len(s) > configsync.MaxTokenLen {
		return "", "", false
	}
	id, secret, ok = strings.Cut(s, ".")
	if !ok || !strings.HasPrefix(id, model.PrefixJoinToken+"_") || len(id) > 64 || secret == "" {
		return "", "", false
	}
	return id, secret, true
}

// ---- enrollment and identity ---------------------------------------------------

// Enroll exchanges a join token for a node identity. remoteIP (the
// client's address) is rate limited to 10 attempts per minute (per /64 for
// IPv6) before anything else is checked. Every problem with the join token
// itself (malformed, unknown, wrong secret, expired, used up) is the same
// ErrUnauthorized, so the endpoint is no oracle; only a caller holding a
// valid token learns about validation errors (422) or a taken name (409),
// and those do not consume a use. The token's use count is incremented in
// the same transaction that creates the node.
func (s *Service) Enroll(ctx context.Context, req configsync.EnrollRequest, remoteIP string) (*configsync.Identity, error) {
	f := s.fleet
	now := s.now()
	if !f.enrollLimit.allow(sourceKey(remoteIP), now) {
		return nil, ErrRateLimited
	}
	tokenID, secret, ok := parseJoinToken(req.JoinToken)
	if !ok {
		secretMatches("", req.JoinToken) // same work as a real check
		return nil, errEnrollDenied
	}
	nodeToken, err := f.newSecret()
	if err != nil {
		return nil, err
	}
	nodeID := model.NewID(model.PrefixNode)

	f.writeMu.Lock()
	defer f.writeMu.Unlock()
	var node *model.Node
	rev, err := s.store.Update(ctx, func(tx store.Tx) error {
		jt, err := store.Get[*model.JoinToken](tx, model.KindJoinToken, tokenID)
		switch {
		case errors.Is(err, store.ErrNotFound):
			secretMatches("", secret)
			return errEnrollDenied
		case err != nil:
			return err
		}
		if !secretMatches(jt.SecretSHA256, secret) || !jt.Usable(now) {
			return errEnrollDenied
		}
		n := newNode(nodeID, req, jt.Defaults, sha256Hex(nodeToken), now, f.tokenTTL)
		if err := n.Validate(); err != nil {
			return err
		}
		if err := checkNodeConflicts(tx, n); err != nil {
			return err
		}
		if err := store.Create(tx, model.KindNode, n); err != nil {
			return err
		}
		jt.Uses++
		if err := store.Update(tx, model.KindJoinToken, jt); err != nil {
			return err
		}
		node = n
		return nil
	})
	if err != nil {
		return nil, err
	}
	f.patchAuth(rev, node.ID, node)
	s.log.Info("node enrolled", "node_id", node.ID, "name", node.Name, "join_token_id", tokenID, "remote", remoteIP)
	return &configsync.Identity{NodeID: node.ID, Token: nodeToken, IssuedAt: now, ExpiresAt: node.TokenExpiresAt}, nil
}

// newNode builds a normalised, active node from an enrollment request and
// the join token's defaults. The cohort comes only from the token (later
// from PATCH), never from the request. With the Hub's Cohort hook wired to
// NodeCohort (fleet.go), this registry cohort replaces the one the edge
// reports in Hub.Edges, which the rollout reads, so an edge cannot place
// itself in the canary cohort.
func newNode(id string, req configsync.EnrollRequest, d model.NodeDefaults, tokenSum string, now time.Time, ttl time.Duration) *model.Node {
	n := &model.Node{
		Meta:           model.Meta{ID: id},
		Name:           req.Name,
		Region:         orDefault(req.Region, d.Region),
		Provider:       orDefault(req.Provider, d.Provider),
		Cell:           orDefault(req.Cell, d.Cell),
		Cohort:         d.Cohort,
		Addrs:          req.Addrs,
		State:          model.NodeActive,
		Weight:         1,
		AgentVersion:   req.Version,
		TokenSHA256:    tokenSum,
		TokenExpiresAt: now.Add(ttl),
		EnrolledAt:     now,
	}
	if len(d.Labels)+len(req.Labels) > 0 {
		n.Labels = make(map[string]string, len(d.Labels)+len(req.Labels))
		maps.Copy(n.Labels, d.Labels)
		maps.Copy(n.Labels, req.Labels) // the request wins; Validate bounds the result
	}
	n.Normalize()
	return n
}

// orDefault returns v unless it is blank, else def.
func orDefault(v, def string) string {
	if strings.TrimSpace(v) != "" {
		return v
	}
	return def
}

// RotateNodeToken is RotateNodeTokenFor without a request ID, as an older
// edge rotates.
func (s *Service) RotateNodeToken(ctx context.Context, nodeID, presented string) (*configsync.Identity, error) {
	return s.RotateNodeTokenFor(ctx, configsync.RotateRequest{EdgeID: nodeID}, presented)
}

// RotateNodeTokenFor replaces node req.EdgeID's token, authenticated by
// the current one (presented). The previous token keeps working until the
// new one is first used, for at most Options.NodeTokenRotateGrace;
// presenting it again meanwhile is a retry of a rotation whose answer was
// lost, and answers the same identity if it carries the rotation's request
// ID (req.RequestID; fleet_rotation.go). A retry with a wrong or missing
// request ID, when the rotation had one, is refused and changes nothing.
// Edges rotate at half-life (configsync.Identity.RotateAfter). Refusals
// are a uniform ErrUnauthorized; rotations and retries are limited to 10
// per minute per node. A request ID longer than
// configsync.MaxRequestIDLen is a validation error.
func (s *Service) RotateNodeTokenFor(ctx context.Context, req configsync.RotateRequest, presented string) (*configsync.Identity, error) {
	nodeID := req.EdgeID
	if len(req.RequestID) > configsync.MaxRequestIDLen {
		return nil, model.Invalid("request_id", "must be at most %d bytes", configsync.MaxRequestIDLen)
	}
	// The in-memory index answers wrong tokens without taking the store's
	// write lock; the transaction below checks again against the store.
	if cur, prev, _ := s.tokenMatch(presented, nodeID); !cur && !prev {
		return nil, errTokenDenied
	}
	f := s.fleet
	now := s.now()
	seed, err := f.newSecret()
	if err != nil {
		return nil, err
	}
	f.writeMu.Lock()
	defer f.writeMu.Unlock()
	var (
		out      *configsync.Identity
		node     *model.Node
		rot      *tokenRotation
		mismatch bool // a retry whose request ID is not the rotation's
		unbound  bool // a retry of a rotation sent without a request ID
	)
	rev, err := s.store.Update(ctx, func(tx store.Tx) error {
		n, err := store.Get[*model.Node](tx, model.KindNode, nodeID)
		if err != nil {
			return err
		}
		r, err := getRotation(tx, nodeID)
		if err != nil {
			return err
		}
		if n.State == model.NodeDisabled {
			return errTokenDenied
		}
		retry := r != nil && r.NewSHA256 == n.TokenSHA256 && now.Before(r.PrevUntil) && f.rotationOpen(nodeID, n.TokenSHA256)
		switch {
		case secretMatches(n.TokenSHA256, presented) && now.Before(n.TokenExpiresAt):
			retry = false // the current token: a new rotation
		case retry && secretMatches(r.PrevSHA256, presented):
			// A retry must prove it comes from the rotation's sender.
			if r.RequestSHA256 != "" && !secretMatches(r.RequestSHA256, req.RequestID) {
				mismatch = true
				return errTokenDenied
			}
		default:
			return errTokenDenied
		}
		if !f.rotateLimit.allow(n.ID, now) {
			return ErrRateLimited
		}
		if retry { // the answer the node lost; nothing changes
			requestID := req.RequestID
			if r.RequestSHA256 == "" {
				requestID, unbound = "", true // derived without one
			}
			out = &configsync.Identity{NodeID: n.ID, Token: rotatedToken(presented, n.ID, r.Seed, requestID), IssuedAt: r.IssuedAt, ExpiresAt: n.TokenExpiresAt}
			return nil
		}
		token := rotatedToken(presented, n.ID, seed, req.RequestID)
		rot = &tokenRotation{
			Meta:       model.Meta{ID: n.ID},
			PrevSHA256: n.TokenSHA256,
			PrevUntil:  now.Add(f.rotateGrace),
			NewSHA256:  sha256Hex(token),
			Seed:       seed,
			IssuedAt:   now,
		}
		if req.RequestID != "" {
			rot.RequestSHA256 = sha256Hex(req.RequestID)
		}
		if n.TokenExpiresAt.Before(rot.PrevUntil) {
			rot.PrevUntil = n.TokenExpiresAt // never past the previous token's own expiry
		}
		n.TokenSHA256 = rot.NewSHA256
		n.TokenExpiresAt = now.Add(f.tokenTTL)
		if err := store.Update(tx, model.KindNode, n); err != nil {
			return err
		}
		if err := putRotation(tx, rot); err != nil {
			return err
		}
		node = n
		out = &configsync.Identity{NodeID: n.ID, Token: token, IssuedAt: now, ExpiresAt: n.TokenExpiresAt}
		return nil
	})
	if mismatch {
		s.log.Warn("node token rotation retry refused: it presents the previous token without the rotation's request ID "+
			"(the previous token may have been stolen)", "node_id", nodeID, "request_id_sent", req.RequestID != "")
	}
	if errors.Is(err, store.ErrNotFound) {
		return nil, errTokenDenied
	}
	if err != nil {
		return nil, err
	}
	if node == nil {
		if unbound {
			s.log.Warn("node token rotation retried without a request ID (an older edge): answered the same token, "+
				"unbound to the original request", "node_id", nodeID)
		} else {
			s.log.Info("node token rotation retried: answered the same token", "node_id", nodeID)
		}
		return out, nil
	}
	f.patchAuth(rev, node.ID, node, rot)
	if rot.RequestSHA256 == "" {
		s.log.Warn("node token rotated without a request ID (an older edge): a retry with the previous token cannot be "+
			"bound to this rotation", "node_id", node.ID, "expires_at", node.TokenExpiresAt, "previous_until", rot.PrevUntil)
	} else {
		s.log.Info("node token rotated; the previous token works until the new one is used", "node_id", node.ID,
			"expires_at", node.TokenExpiresAt, "previous_until", rot.PrevUntil)
	}
	return out, nil
}

// rotationOpen reports whether the index still has node id's rotation to
// the token with digest newHex open: its new token was not used yet. An
// index not loaded yet says open (the store's record decides).
func (f *fleetState) rotationOpen(id, newHex string) bool {
	f.authMu.RLock()
	defer f.authMu.RUnlock()
	if !f.authLoaded {
		return true
	}
	e, ok := f.auth[id]
	return ok && hex.EncodeToString(e.sum[:]) == newHex && !e.prevUntil.IsZero()
}

// RotateNodeTokenAdmin issues a new token for node id without the current
// one, for re-provisioning (e.g. after the node was disabled or lost its
// identity file). The old token, and one an earlier rotation left open,
// are invalid at once. A disabled node stays disabled: its new token
// works only once it is re-enabled.
func (s *Service) RotateNodeTokenAdmin(ctx context.Context, id string) (*configsync.Identity, model.Rev, error) {
	return s.issueNodeToken(ctx, id, s.now(), func(*model.Node) error { return nil })
}

// issueNodeToken gives node id a fresh token once check accepts the node.
func (s *Service) issueNodeToken(ctx context.Context, id string, now time.Time, check func(*model.Node) error) (*configsync.Identity, model.Rev, error) {
	f := s.fleet
	token, err := f.newSecret()
	if err != nil {
		return nil, 0, err
	}
	f.writeMu.Lock()
	defer f.writeMu.Unlock()
	var node *model.Node
	rev, err := s.store.Update(ctx, func(tx store.Tx) error {
		n, err := store.Get[*model.Node](tx, model.KindNode, id)
		if err != nil {
			return err
		}
		if err := check(n); err != nil {
			return err
		}
		n.TokenSHA256 = sha256Hex(token)
		n.TokenExpiresAt = now.Add(f.tokenTTL)
		if err := store.Update(tx, model.KindNode, n); err != nil {
			return err
		}
		if err := deleteRotation(tx, n.ID); err != nil { // fleet_rotation.go
			return err
		}
		node = n
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	f.patchAuth(rev, node.ID, node)
	s.log.Info("node token issued", "node_id", node.ID, "expires_at", node.TokenExpiresAt)
	return &configsync.Identity{NodeID: node.ID, Token: token, IssuedAt: now, ExpiresAt: node.TokenExpiresAt}, rev, nil
}
