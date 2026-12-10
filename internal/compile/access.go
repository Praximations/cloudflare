package compile

import (
	"slices"
	"strings"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/policy"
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

// Kinds of AccessFindings.
const (
	// FindingNoAccess: a rule reads auth.* but the zone has no access
	// configuration and no unexpired service token.
	FindingNoAccess = "no_access"
	// FindingNoClientCAs: a rule reads tls.client.* but the zone has no
	// client CAs.
	FindingNoClientCAs = "no_client_cas"
)

// AccessFindings reports the enabled rules of compiled zone z that read
// access signals z cannot produce. The edge reads those signals as known
// false and "" (it logs "rules read auth.* but the zone has no access
// configuration"), so such a rule fails closed: a block on "not
// auth.valid" blocks every request, an allow or skip on auth.valid never
// applies. Nothing else surfaces this, and it can follow from a write that
// does not touch the rules (deleting the access configuration or the last
// token, dropping the client CAs) or from the last token expiring. A rule
// counts when its expression or a rate-limit characteristic names an
// auth.* or tls.client.* field, as at the edge. lists maps list names to
// kinds, as for ValidateRules; an expression that does not compile is
// skipped (Compile reports it). One finding per rule and kind, in phase
// and rule order.
func AccessFindings(z *edgeconfig.Zone, lists map[string]string) []policy.Finding {
	if z == nil || z.Policy == nil {
		return nil
	}
	noAuth := z.Access == nil
	noCert := z.Access == nil || z.Access.ClientCAs == ""
	if !noAuth && !noCert {
		return nil
	}
	var out []policy.Finding
	for _, ph := range z.Policy.Phases {
		for i := range ph.Rules {
			r := &ph.Rules[i]
			auth, cert := accessRefs(r, lists)
			if auth && noAuth {
				out = append(out, policy.Finding{Kind: FindingNoAccess, Phase: ph.Name, RuleID: r.ID,
					Message: "the rule reads auth.* but the zone has no access configuration and no unexpired service token: no request authenticates (auth.valid is false), so the rule fails closed"})
			}
			if cert && noCert {
				out = append(out, policy.Finding{Kind: FindingNoClientCAs, Phase: ph.Name, RuleID: r.ID,
					Message: "the rule reads tls.client.* but the zone has no client CAs: no client certificate verifies (tls.client.verified is false), so the rule fails closed"})
			}
		}
	}
	return out
}

// accessRefs reports whether rule r reads auth.* and tls.client.* fields.
func accessRefs(r *edgeconfig.Rule, lists map[string]string) (auth, cert bool) {
	note := func(field string) {
		switch {
		case strings.HasPrefix(field, "auth."):
			auth = true
		case strings.HasPrefix(field, "tls.client."):
			cert = true
		}
	}
	if prog, err := policy.Compile(r.Expression, policy.Options{Lists: lists, Stored: true}); err == nil {
		for _, f := range prog.Fields() {
			note(f)
		}
	}
	if r.Params != nil && r.Params.RateLimit != nil {
		for _, c := range r.Params.RateLimit.Characteristics {
			if ref, err := policy.ParseFieldRef(c); err == nil {
				note(ref.Name)
			}
		}
	}
	return auth, cert
}
