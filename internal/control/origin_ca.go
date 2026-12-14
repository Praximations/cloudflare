package control

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/store"
)

// Origin hygiene warnings: zones whose origin leg is encrypted but not
// authenticated (ssl_mode full), and pool CA bundles that no proxied
// request verifies against.
// The bundle itself (model.Pool.OriginCAPEM) is checked at save time by
// model.Pool.Validate (model.ParseOriginCAPEM): a refused bundle is a 422
// naming origin_ca_pem, its message starting with model.InvalidOriginCA.

// Kinds of warning.
const (
	// WarnOriginUnverified: the zone is on ssl_mode full, which encrypts
	// to the origin but does not verify its certificate, so anyone on the
	// path to the origin can impersonate it.
	WarnOriginUnverified = "origin_unverified"
	// WarnOriginCAUnused: the pool has an origin CA bundle but no enabled
	// route of a zone in ssl_mode strict sends traffic to it, so proxied
	// requests do not verify against the bundle (yet). The pool's https
	// health checks that verify already do, in every ssl_mode: the edge's
	// health checker does not know the zones' modes.
	WarnOriginCAUnused = "origin_ca_unused"
)

// maxOriginUnverifiedWarnings bounds the origin_unverified lines of
// ConfigStatus.Warnings; a last line counts the rest.
const maxOriginUnverifiedWarnings = 20

// ZoneWarning is a zone setting worth attention that does not stop a save.
type ZoneWarning struct {
	Kind    string `json:"kind"`  // WarnOriginUnverified
	Field   string `json:"field"` // e.g. "settings.ssl_mode"
	Message string `json:"message"`
}

// ZoneWarnings returns the warnings of zone z for its GET and PATCH
// responses: origin_unverified when z is on ssl_mode full. It looks at the
// setting alone (not at the zone's routes), so it also warns about a zone
// that has no https origin yet.
func (s *Service) ZoneWarnings(z *model.Zone) []ZoneWarning {
	if z == nil || z.Settings.SSLMode != model.SSLFull {
		return nil
	}
	return []ZoneWarning{{
		Kind:  WarnOriginUnverified,
		Field: "settings.ssl_mode",
		Message: "ssl_mode full encrypts traffic to the origin but does not verify its certificate; " +
			"use strict (with the pool's origin_ca_pem for an origin on a private CA)",
	}}
}

// originUnverifiedWarnings returns the ConfigStatus lines of the zones of
// cfg (the published config) on ssl_mode full that have at least one
// proxied route (an explicit route or a proxied DNS record) to a pool with
// an origin reached over HTTPS, that is any origin but a tunnel: one line
// per zone in name order, at most maxOriginUnverifiedWarnings, then a line
// counting the rest. A nil cfg (nothing published yet) has none.
func originUnverifiedWarnings(cfg *edgeconfig.Config) []string {
	if cfg == nil {
		return nil
	}
	var httpsPools map[string]bool // pool ID -> has a non-tunnel origin; built on first use
	viaHTTPS := func(z *edgeconfig.Zone) bool {
		if httpsPools == nil {
			httpsPools = make(map[string]bool, len(cfg.Pools))
			for i := range cfg.Pools {
				p := &cfg.Pools[i]
				for _, o := range p.Origins {
					if !strings.HasPrefix(o.Address, model.TunnelPrefix) {
						httpsPools[p.ID] = true
						break
					}
				}
			}
		}
		for _, h := range z.Hosts {
			for _, r := range h.Routes {
				for _, id := range r.Pools {
					if httpsPools[id] {
						return true
					}
				}
			}
		}
		return false
	}
	var out []string
	more := 0
	for i := range cfg.Zones {
		z := &cfg.Zones[i]
		if z.Settings.SSLMode != string(model.SSLFull) || !viaHTTPS(z) {
			continue
		}
		if len(out) == maxOriginUnverifiedWarnings {
			more++
			continue
		}
		out = append(out, fmt.Sprintf("zone %s: ssl_mode full does not verify the origin certificate (%s)", z.Name, WarnOriginUnverified))
	}
	if more > 0 {
		out = append(out, fmt.Sprintf("... and %d more zones (%s)", more, WarnOriginUnverified))
	}
	return out
}

// originCAUnused returns the origin_ca_unused warning of pool p, if p has
// an origin CA bundle and no enabled route of a zone in ssl_mode strict
// uses p. It reads the committed routes and zones (one scan of the routes,
// as a pool update's dry run does); if they cannot be read, it does not
// warn.
func (s *Service) originCAUnused(p *model.Pool) (OriginWarning, bool) {
	if p == nil || p.OriginCAPEM == "" {
		return OriginWarning{}, false
	}
	used := false
	err := s.store.View(context.Background(), func(tx store.Tx) error {
		routes, err := poolRoutes(tx, p.ID)
		if err != nil {
			return err
		}
		for _, r := range routes {
			if r.Disabled {
				continue
			}
			z, err := getZone(tx, r.ZoneID)
			if errors.Is(err, store.ErrNotFound) {
				continue
			}
			if err != nil {
				return err
			}
			if z.Settings.SSLMode == model.SSLStrict {
				used = true
				return nil
			}
		}
		return nil
	})
	if err != nil || used {
		return OriginWarning{}, false
	}
	return OriginWarning{
		Kind:  WarnOriginCAUnused,
		Field: "origin_ca_pem",
		Message: "no enabled route of a zone in ssl_mode strict uses this pool, so proxied requests do not verify " +
			"against its origin CA bundle (full does not verify origin certificates); the pool's https health checks " +
			"that verify already do, in place of the edge's roots: an origin whose certificate the bundle does not cover " +
			"is marked unhealthy",
	}, true
}
