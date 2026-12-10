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

// solver implements certs.BatchSolver for one challenge type.
type solver struct {
	s   *Service
	typ string
}

var _ certs.BatchSolver = (*solver)(nil)

// maxChallengesPerCall bounds the challenges of one PresentAll or
// CleanUpAll: one ACME order (certs allows 50 names, so 50 authorizations).
const maxChallengesPerCall = 64

// Type implements certs.Solver.
func (v *solver) Type() string { return v.typ }

// Present implements certs.Solver.
func (v *solver) Present(ctx context.Context, ch certs.Challenge) error {
	return v.PresentAll(ctx, []certs.Challenge{ch})
}

// CleanUp implements certs.Solver.
func (v *solver) CleanUp(ctx context.Context, ch certs.Challenge) error {
	return v.CleanUpAll(ctx, []certs.Challenge{ch})
}

// PresentAll implements certs.BatchSolver: it stores every challenge in one
// transaction, so that the edges get them in one revision (one staged
// rollout instead of one per authorization), and returns once every live
// edge has applied it.
func (v *solver) PresentAll(ctx context.Context, chs []certs.Challenge) error {
	if len(chs) == 0 {
		return nil
	}
	if len(chs) > maxChallengesPerCall {
		return fmt.Errorf("control: %d %s challenges at once, the limit is %d", len(chs), v.typ, maxChallengesPerCall)
	}
	for _, ch := range chs {
		if ch.Type != v.typ {
			return fmt.Errorf("control: %s solver asked to present a %s challenge", v.typ, ch.Type)
		}
	}
	what := v.describe(chs)
	expires := v.s.now().Add(challengeLifetime)
	rev, err := v.s.store.Update(ctx, func(tx store.Tx) error {
		touched := map[string]*model.Zone{}
		var order []*model.Zone
		for _, ch := range chs {
			domain := challengeDomain(ch.Domain)
			z, err := zoneFor(tx, domain)
			if err != nil {
				return err
			}
			if prev, ok := touched[z.ID]; ok {
				z = prev // one zone object per transaction (touchZone)
			} else {
				touched[z.ID] = z
				order = append(order, z)
			}
			c := &model.Challenge{
				Meta:      model.Meta{ID: model.NewID(model.PrefixChallenge)},
				ZoneID:    z.ID,
				Type:      v.typ,
				Name:      v.recordName(domain),
				Token:     ch.Token,
				Value:     ch.Value,
				ExpiresAt: expires,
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
		}
		for _, z := range order {
			if err := v.s.dryRunZone(tx, z); err != nil {
				return err
			}
			if err := touchZone(tx, z); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("control: present %s: %w", what, err)
	}
	if err := v.s.WaitApplied(ctx, uint64(rev)); err != nil {
		return fmt.Errorf("control: waiting for edges to apply %s: %w", what, err)
	}
	return nil
}

// CleanUpAll implements certs.BatchSolver: it deletes, in one transaction,
// the challenges PresentAll wrote for chs. Material that is already gone
// (or whose zone is) is not an error.
func (v *solver) CleanUpAll(ctx context.Context, chs []certs.Challenge) error {
	if len(chs) == 0 {
		return nil
	}
	if len(chs) > maxChallengesPerCall {
		return fmt.Errorf("control: %d %s challenges at once, the limit is %d", len(chs), v.typ, maxChallengesPerCall)
	}
	_, err := v.s.store.Update(ctx, func(tx store.Tx) error {
		touched := map[string]*model.Zone{}
		var order []*model.Zone
		for _, ch := range chs {
			domain := challengeDomain(ch.Domain)
			z, err := zoneFor(tx, domain)
			if errors.Is(err, store.ErrNotFound) {
				continue // the zone is gone, and its challenges with it
			}
			if err != nil {
				return err
			}
			if prev, ok := touched[z.ID]; ok {
				z = prev
			}
			deleted, err := v.deleteMatching(tx, z.ID, v.recordName(domain), ch)
			if err != nil {
				return err
			}
			if deleted && touched[z.ID] == nil {
				touched[z.ID] = z
				order = append(order, z)
			}
		}
		for _, z := range order {
			if err := touchZone(tx, z); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("control: clean up %s: %w", v.describe(chs), err)
	}
	return nil
}

// deleteMatching deletes zone zoneID's challenges of this solver's type
// published at name for ch, and reports whether it deleted any.
func (v *solver) deleteMatching(tx store.Tx, zoneID, name string, ch certs.Challenge) (bool, error) {
	list, err := store.List[*model.Challenge](tx, model.KindChallenge, zoneID)
	if err != nil {
		return false, err
	}
	deleted := false
	for _, c := range list {
		if c.Type != v.typ || c.Name != name || c.Value != ch.Value || (v.typ == "http-01" && c.Token != ch.Token) {
			continue
		}
		if err := store.Delete(tx, model.KindChallenge, c.ID, 0); err != nil {
			return false, err
		}
		deleted = true
	}
	return deleted, nil
}

// describe names chs for messages: "the dns-01 challenge for a.example"
// or "3 dns-01 challenges (a.example, ...)".
func (v *solver) describe(chs []certs.Challenge) string {
	if len(chs) == 1 {
		return fmt.Sprintf("the %s challenge for %s", v.typ, challengeDomain(chs[0].Domain))
	}
	names := make([]string, 0, min(len(chs), 3))
	for _, ch := range chs[:min(len(chs), 3)] {
		names = append(names, challengeDomain(ch.Domain))
	}
	if len(chs) > 3 {
		names = append(names, "...")
	}
	return fmt.Sprintf("%d %s challenges (%s)", len(chs), v.typ, strings.Join(names, ", "))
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
