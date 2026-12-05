package control

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/store"
)

// ---- access configuration -------------------------------------------------------

// GetAccessConfig returns the access configuration of zone zoneID;
// store.ErrNotFound when it has none.
func (s *Service) GetAccessConfig(ctx context.Context, zoneID string) (*model.AccessConfig, error) {
	var out *model.AccessConfig
	err := s.store.View(ctx, func(tx store.Tx) error {
		if _, err := getZone(tx, zoneID); err != nil {
			return err
		}
		var err error
		out, err = findAccessConfig(tx, zoneID)
		if err == nil && out == nil {
			err = fmt.Errorf("%w: zone %s has no access configuration", store.ErrNotFound, zoneID)
		}
		return err
	})
	return out, err
}

// PutAccessConfig replaces the access configuration of zone zoneID with ac
// (its Meta and ZoneID are ignored), creating it if needed. version is the
// expected version (0 = unconditional; non-zero when none exists is a
// conflict). It reports whether the configuration was created.
func (s *Service) PutAccessConfig(ctx context.Context, zoneID string, ac *model.AccessConfig, version uint64) (*model.AccessConfig, bool, model.Rev, error) {
	if ac == nil {
		return nil, false, 0, model.Invalid("", "access configuration is required")
	}
	cfg := cloneAccessConfig(ac)
	cfg.ZoneID = zoneID
	cfg.Normalize()
	if err := cfg.Validate(); err != nil {
		return nil, false, 0, err
	}
	newID := model.NewID(model.PrefixAccessConfig)
	created := false
	rev, err := s.store.Update(ctx, func(tx store.Tx) error {
		z, err := getZone(tx, zoneID)
		if err != nil {
			return err
		}
		cur, err := findAccessConfig(tx, z.ID)
		if err != nil {
			return err
		}
		if cur == nil {
			if version != 0 {
				return fmt.Errorf("%w: zone %s has no access configuration", store.ErrConflict, z.ID)
			}
			cfg.Meta = model.Meta{ID: newID}
			created = true
			err = store.Create(tx, model.KindAccessConfig, cfg)
		} else {
			if err := checkVersion(version, cur.Version); err != nil {
				return err
			}
			cfg.Meta = cur.Meta
			err = store.Update(tx, model.KindAccessConfig, cfg)
		}
		if err != nil {
			return err
		}
		if err := s.dryRunZone(tx, z); err != nil {
			return err
		}
		return touchZone(tx, z)
	})
	if err != nil {
		return nil, false, 0, err
	}
	return cfg, created, rev, nil
}

// DeleteAccessConfig deletes the access configuration of zone zoneID.
// version is the expected version (0 = unconditional).
func (s *Service) DeleteAccessConfig(ctx context.Context, zoneID string, version uint64) (model.Rev, error) {
	return s.store.Update(ctx, func(tx store.Tx) error {
		z, err := getZone(tx, zoneID)
		if err != nil {
			return err
		}
		cur, err := findAccessConfig(tx, z.ID)
		if err != nil {
			return err
		}
		if cur == nil {
			return fmt.Errorf("%w: zone %s has no access configuration", store.ErrNotFound, z.ID)
		}
		if err := checkVersion(version, cur.Version); err != nil {
			return err
		}
		if err := store.Delete(tx, model.KindAccessConfig, cur.ID, cur.Version); err != nil {
			return err
		}
		return touchZone(tx, z)
	})
}

// findAccessConfig returns the access configuration of zone zoneID, or nil.
func findAccessConfig(tx store.Tx, zoneID string) (*model.AccessConfig, error) {
	all, err := store.List[*model.AccessConfig](tx, model.KindAccessConfig, zoneID)
	if err != nil || len(all) == 0 {
		return nil, err
	}
	return all[0], nil
}

func cloneAccessConfig(ac *model.AccessConfig) *model.AccessConfig {
	cp := *ac
	cp.JWT = make([]model.JWTValidator, len(ac.JWT))
	for i, j := range ac.JWT {
		j.Audiences = slices.Clone(j.Audiences)
		cp.JWT[i] = j
	}
	return &cp
}

// ---- service tokens -------------------------------------------------------------

// ServiceTokenRequest is the input of CreateServiceToken.
type ServiceTokenRequest struct {
	Name string `json:"name"`
	// ExpiresAt is optional; when set it must lie in the future and at
	// most model.MaxServiceTokenTTL (5 years) ahead.
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

// CreateServiceToken creates a service token for zone zoneID. It returns
// the token without its secret hash and the client secret, which is not
// stored and cannot be shown again; clients authenticate with the token ID
// as client ID and the secret. Names are unique within a zone.
func (s *Service) CreateServiceToken(ctx context.Context, zoneID string, req ServiceTokenRequest) (*model.ServiceToken, string, model.Rev, error) {
	secret, err := newClientSecret()
	if err != nil {
		return nil, "", 0, err
	}
	now := s.now()
	t := &model.ServiceToken{
		Meta:         model.Meta{ID: model.NewID(model.PrefixServiceToken)},
		ZoneID:       zoneID,
		Name:         req.Name,
		SecretSHA256: sha256Hex(secret),
		ExpiresAt:    req.ExpiresAt,
	}
	t.Normalize()
	ve := &model.ValidationError{}
	ve.Merge("", t.Validate())
	if t.ExpiresAt != nil {
		switch e := *t.ExpiresAt; {
		case !e.After(now):
			ve.Add("expires_at", "must lie in the future")
		case e.Sub(now) > model.MaxServiceTokenTTL:
			ve.Add("expires_at", "must be at most %s ahead", model.MaxServiceTokenTTL)
		}
	}
	if err := ve.Err(); err != nil {
		return nil, "", 0, err
	}
	rev, err := s.store.Update(ctx, func(tx store.Tx) error {
		z, err := getZone(tx, zoneID)
		if err != nil {
			return err
		}
		tokens, err := store.List[*model.ServiceToken](tx, model.KindServiceToken, z.ID)
		if err != nil {
			return err
		}
		if len(tokens) >= model.MaxServiceTokens {
			return model.Invalid("", "the zone already has %d service tokens (the limit); delete unused or expired ones first", model.MaxServiceTokens)
		}
		for _, o := range tokens {
			if strings.EqualFold(o.Name, t.Name) {
				return fmt.Errorf("%w: zone %s already has a service token named %q (%s)", store.ErrExists, z.ID, o.Name, o.ID)
			}
		}
		if err := store.Create(tx, model.KindServiceToken, t); err != nil {
			return err
		}
		if err := s.dryRunZone(tx, z); err != nil {
			return err
		}
		return touchZone(tx, z)
	})
	if err != nil {
		return nil, "", 0, err
	}
	s.log.Info("service token created", "zone_id", zoneID, "token_id", t.ID, "name", t.Name)
	return t.Redacted(), secret, rev, nil
}

// ListServiceTokens returns the service tokens of zone zoneID (without
// secret hashes), ordered by ID. Expired tokens are listed too; they are
// not published.
func (s *Service) ListServiceTokens(ctx context.Context, zoneID string) ([]*model.ServiceToken, error) {
	var out []*model.ServiceToken
	err := s.store.View(ctx, func(tx store.Tx) error {
		if _, err := getZone(tx, zoneID); err != nil {
			return err
		}
		all, err := store.List[*model.ServiceToken](tx, model.KindServiceToken, zoneID)
		if err != nil {
			return err
		}
		out = make([]*model.ServiceToken, len(all))
		for i, t := range all {
			out[i] = t.Redacted()
		}
		return nil
	})
	return out, err
}

// GetServiceToken returns service token id of zone zoneID without its
// secret hash.
func (s *Service) GetServiceToken(ctx context.Context, zoneID, id string) (*model.ServiceToken, error) {
	var out *model.ServiceToken
	err := s.store.View(ctx, func(tx store.Tx) error {
		t, err := getServiceToken(tx, zoneID, id)
		if err == nil {
			out = t.Redacted()
		}
		return err
	})
	return out, err
}

// RotateServiceToken replaces the secret of service token id and returns
// the new secret (shown once). The old secret stops working once the
// change reaches the edges. version is the expected version (0 =
// unconditional). An expired token cannot be rotated.
func (s *Service) RotateServiceToken(ctx context.Context, zoneID, id string, version uint64) (*model.ServiceToken, string, model.Rev, error) {
	secret, err := newClientSecret()
	if err != nil {
		return nil, "", 0, err
	}
	var out *model.ServiceToken
	rev, err := s.store.Update(ctx, func(tx store.Tx) error {
		t, err := getServiceToken(tx, zoneID, id)
		if err != nil {
			return err
		}
		if err := checkVersion(version, t.Version); err != nil {
			return err
		}
		if t.Expired(s.now()) {
			return model.Invalid("expires_at", "the token expired at %s; create a new one", t.ExpiresAt.Format(time.RFC3339))
		}
		z, err := getZone(tx, zoneID)
		if err != nil {
			return err
		}
		t.SecretSHA256 = sha256Hex(secret)
		if err := store.Update(tx, model.KindServiceToken, t); err != nil {
			return err
		}
		out = t.Redacted()
		return touchZone(tx, z)
	})
	if err != nil {
		return nil, "", 0, err
	}
	s.log.Info("service token secret rotated", "zone_id", zoneID, "token_id", id)
	return out, secret, rev, nil
}

// DeleteServiceToken deletes service token id of zone zoneID. version is
// the expected version (0 = unconditional).
func (s *Service) DeleteServiceToken(ctx context.Context, zoneID, id string, version uint64) (model.Rev, error) {
	return s.store.Update(ctx, func(tx store.Tx) error {
		t, err := getServiceToken(tx, zoneID, id)
		if err != nil {
			return err
		}
		if err := checkVersion(version, t.Version); err != nil {
			return err
		}
		z, err := getZone(tx, zoneID)
		if err != nil {
			return err
		}
		if err := store.Delete(tx, model.KindServiceToken, id, t.Version); err != nil {
			return err
		}
		return touchZone(tx, z)
	})
}

// getServiceToken loads service token id and checks that it belongs to
// zone zoneID.
func getServiceToken(tx store.Tx, zoneID, id string) (*model.ServiceToken, error) {
	t, err := store.Get[*model.ServiceToken](tx, model.KindServiceToken, id)
	if err != nil {
		return nil, err
	}
	if t.ZoneID != zoneID {
		return nil, store.ErrNotFound
	}
	return t, nil
}
