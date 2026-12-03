package control

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Praximations/cloudflare/internal/certs"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/store"
)

// challengeLifetime is how long published challenge material stays valid.
const challengeLifetime = time.Hour

// Solvers returns the dns-01 and http-01 solvers, for certs.ACMEIssuer.
// They publish challenge material as Challenge objects, which the compiler
// ships to every edge; Present returns once every live edge has applied
// the revision that carries it. The publisher (Run) must be running.
func (s *Service) Solvers() []certs.Solver {
	return []certs.Solver{
		&solver{s: s, typ: "dns-01"},
		&solver{s: s, typ: "http-01"},
	}
}

// solver implements certs.Solver for one challenge type.
type solver struct {
	s   *Service
	typ string
}

// Type implements certs.Solver.
func (v *solver) Type() string { return v.typ }

// Present implements certs.Solver.
func (v *solver) Present(ctx context.Context, ch certs.Challenge) error {
	if ch.Type != v.typ {
		return fmt.Errorf("control: %s solver asked to present a %s challenge", v.typ, ch.Type)
	}
	domain := challengeDomain(ch.Domain)
	id := model.NewID(model.PrefixChallenge)
	rev, err := v.s.store.Update(ctx, func(tx store.Tx) error {
		z, err := zoneFor(tx, domain)
		if err != nil {
			return err
		}
		c := &model.Challenge{
			Meta:      model.Meta{ID: id},
			ZoneID:    z.ID,
			Type:      v.typ,
			Name:      v.recordName(domain),
			Token:     ch.Token,
			Value:     ch.Value,
			ExpiresAt: v.s.now().Add(challengeLifetime),
		}
		if v.typ == "dns-01" {
			c.Token = "" // only http-01 has a token
		}
		if err := c.Validate(); err != nil {
			return err
		}
		if err := store.Create(tx, model.KindChallenge, c); err != nil {
			return err
		}
		if err := v.s.dryRunZone(tx, z); err != nil {
			return err
		}
		return touchZone(tx, z)
	})
	if err != nil {
		return fmt.Errorf("control: present %s challenge for %s: %w", v.typ, domain, err)
	}
	if err := v.s.WaitApplied(ctx, uint64(rev)); err != nil {
		return fmt.Errorf("control: waiting for edges to apply the %s challenge for %s: %w", v.typ, domain, err)
	}
	return nil
}

// CleanUp implements certs.Solver: it deletes the challenges Present wrote
// for ch. Cleaning up material that is already gone is not an error.
func (v *solver) CleanUp(ctx context.Context, ch certs.Challenge) error {
	domain := challengeDomain(ch.Domain)
	name := v.recordName(domain)
	_, err := v.s.store.Update(ctx, func(tx store.Tx) error {
		z, err := zoneFor(tx, domain)
		if errors.Is(err, store.ErrNotFound) {
			return nil // the zone is gone, and its challenges with it
		}
		if err != nil {
			return err
		}
		chs, err := store.List[*model.Challenge](tx, model.KindChallenge, z.ID)
		if err != nil {
			return err
		}
		deleted := false
		for _, c := range chs {
			if c.Type != v.typ || c.Name != name || c.Value != ch.Value || (v.typ == "http-01" && c.Token != ch.Token) {
				continue
			}
			if err := store.Delete(tx, model.KindChallenge, c.ID, 0); err != nil {
				return err
			}
			deleted = true
		}
		if !deleted {
			return nil
		}
		return touchZone(tx, z)
	})
	if err != nil {
		return fmt.Errorf("control: clean up %s challenge for %s: %w", v.typ, domain, err)
	}
	return nil
}

// recordName is where the challenge is published: the host itself for
// http-01, "_acme-challenge.<host>" for dns-01.
func (v *solver) recordName(domain string) string {
	if v.typ == "dns-01" {
		return "_acme-challenge." + domain
	}
	return domain
}

// challengeDomain canonicalises an ACME identifier (without "*.").
func challengeDomain(d string) string {
	return strings.TrimPrefix(canonName(d), "*.")
}

// zoneFor returns the zone that contains name (longest suffix match).
func zoneFor(tx store.Tx, name string) (*model.Zone, error) {
	zones, err := store.List[*model.Zone](tx, model.KindZone, "")
	if err != nil {
		return nil, err
	}
	var best *model.Zone
	for _, z := range zones {
		if model.InZone(name, z.Name) && (best == nil || len(z.Name) > len(best.Name)) {
			best = z
		}
	}
	if best == nil {
		return nil, fmt.Errorf("%w: no zone contains %s", store.ErrNotFound, name)
	}
	return best, nil
}
