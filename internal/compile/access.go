package compile

import (
	"slices"
	"strings"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
)

// defaultJWTHeader is the header a JWT is read from when a validator names
// none (Bearer scheme).
const defaultJWTHeader = "Authorization"

// compileAccess returns the zone's credential verifiers, or nil when the
// zone has no access configuration and no unexpired service token.
// Expired service tokens (at the compile time) are omitted; the edge also
// enforces ExpiresAt itself, since a token can expire between publishes.
// JWT validators keep their configured order; service tokens are sorted by
// ID.
func (zc *zoneCompiler) compileAccess() (*edgeconfig.Access, error) {
	var cfg *model.AccessConfig
	for _, ac := range zc.features.AccessConfigs {
		if ac == nil || ac.ZoneID != zc.zone.ID {
			continue
		}
		if cfg != nil {
			return nil, zc.errorf("more than one access configuration (%s, %s)", cfg.ID, ac.ID)
		}
		cfg = ac
	}
	var tokens []edgeconfig.ServiceToken
	for _, t := range zc.features.ServiceTokens {
		if t == nil || t.ZoneID != zc.zone.ID || t.Expired(zc.now) {
			continue
		}
		if err := t.Validate(); err != nil {
			return nil, zc.errorf("service token %s: %w", t.ID, err)
		}
		st := edgeconfig.ServiceToken{ID: t.ID, Name: t.Name, SecretSHA256: t.SecretSHA256}
		if t.ExpiresAt != nil {
			st.ExpiresAt = t.ExpiresAt.UTC()
		}
		tokens = append(tokens, st)
	}
	if cfg == nil && len(tokens) == 0 {
		return nil, nil
	}
	slices.SortFunc(tokens, func(a, b edgeconfig.ServiceToken) int { return strings.Compare(a.ID, b.ID) })
	out := &edgeconfig.Access{ServiceTokens: tokens}
	if cfg != nil {
		if err := cfg.Validate(); err != nil {
			return nil, zc.errorf("access configuration %s: %w", cfg.ID, err)
		}
		for _, j := range cfg.JWT {
			header := j.Header
			if header == "" {
				header = defaultJWTHeader
			}
			auds := slices.Clone(j.Audiences)
			slices.Sort(auds)
			out.JWT = append(out.JWT, edgeconfig.JWTValidator{
				Name:      j.Name,
				Issuer:    j.Issuer,
				Audiences: auds,
				JWKS:      j.JWKS,
				Header:    header,
				Cookie:    j.Cookie,
			})
		}
		out.ClientCAs = cfg.ClientCAs
	}
	return out, nil
}
