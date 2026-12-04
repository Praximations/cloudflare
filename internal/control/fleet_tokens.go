package control

import (
	"context"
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

// RotateNodeToken replaces node nodeID's token, authenticated by the
// current one (presented). The old token is invalid at once. Edges rotate
// at half-life (configsync.Identity.RotateAfter). Refusals are a uniform
// ErrUnauthorized; successful rotations are limited to 10 per minute per
// node.
func (s *Service) RotateNodeToken(ctx context.Context, nodeID, presented string) (*configsync.Identity, error) {
	// The in-memory index answers wrong tokens without taking the store's
	// write lock; the transaction below checks again against the store.
	if !s.Authorize(presented, nodeID) {
		return nil, errTokenDenied
	}
	now := s.now()
	id, _, err := s.issueNodeToken(ctx, nodeID, now, func(n *model.Node) error {
		if !secretMatches(n.TokenSHA256, presented) || n.State == model.NodeDisabled || !now.Before(n.TokenExpiresAt) {
			return errTokenDenied
		}
		if !s.fleet.rotateLimit.allow(n.ID, now) {
			return ErrRateLimited
		}
		return nil
	})
	if errors.Is(err, store.ErrNotFound) {
		return nil, errTokenDenied
	}
	return id, err
}

// RotateNodeTokenAdmin issues a new token for node id without the current
// one, for re-provisioning (e.g. after the node was disabled or lost its
// identity file). The old token is invalid at once. A disabled node stays
// disabled: its new token works only once it is re-enabled.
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
