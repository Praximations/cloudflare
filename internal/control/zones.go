package control

import (
	"cmp"
	"context"
	"fmt"
	"hash/fnv"
	"slices"
	"strings"

	"github.com/Praximations/cloudflare/internal/compile"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/store"
)

// nameserversPerZone is how many platform nameservers a zone is assigned.
const nameserversPerZone = 2

// CreateZone creates a pending zone called name. settings, if non-nil,
// replaces model.DefaultZoneSettings entirely. The name is normalised and
// must not be, or lie under, the platform zone; a zone equal to, above or
// below an existing zone is store.ErrExists. With automatic certificates
// from the dev CA, a managed certificate for [apex, *.apex] is created in
// the same transaction.
func (s *Service) CreateZone(ctx context.Context, name string, settings *model.ZoneSettings) (*model.Zone, model.Rev, error) {
	n, err := model.NormalizeName(name, model.NameOptions{MinLabels: 2})
	if err != nil {
		return nil, 0, model.Invalid("name", "%s", err.Error())
	}
	if pz := s.platform.Zone; pz != "" && model.InZone(n, pz) {
		return nil, 0, model.Invalid("name", "%s is reserved for the platform zone %s", n, pz)
	}
	st := model.DefaultZoneSettings()
	if settings != nil {
		st = *settings
	}
	if err := checkSettings(&st); err != nil {
		return nil, 0, err
	}
	id := model.NewID(model.PrefixZone)
	certID := model.NewID(model.PrefixCertificate)

	var out *model.Zone
	var certCreated bool
	rev, err := s.store.Update(ctx, func(tx store.Tx) error {
		z := &model.Zone{
			Meta:        model.Meta{ID: id},
			Name:        n,
			Status:      model.ZonePending,
			Nameservers: s.assignNameservers(n),
			Settings:    st,
			ContentRev:  tx.Rev(),
		}
		if err := z.Validate(); err != nil {
			return err
		}
		if err := checkNoOverlap(tx, n); err != nil {
			return err
		}
		if err := s.compileZone(tx, z, nil); err != nil {
			return err
		}
		if err := store.Create(tx, model.KindZone, z); err != nil {
			return err
		}
		created, err := s.ensureAutoCert(tx, z, certID)
		if err != nil {
			return err
		}
		out, certCreated = z, created
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	if certCreated {
		s.nudgeCerts()
	}
	return out, rev, nil
}

// checkNoOverlap returns store.ErrExists if a zone called name, or a zone
// above or below it, exists.
func checkNoOverlap(tx store.Tx, name string) error {
	zones, err := store.List[*model.Zone](tx, model.KindZone, "")
	if err != nil {
		return err
	}
	for _, z := range zones {
		switch {
		case z.Name == name:
			return fmt.Errorf("%w: zone %s already exists", store.ErrExists, name)
		case model.InZone(name, z.Name), model.InZone(z.Name, name):
			return fmt.Errorf("%w: zone %s overlaps existing zone %s", store.ErrExists, name, z.Name)
		}
	}
	return nil
}

// assignNameservers picks the zone's nameservers by rendezvous hashing: the
// platform nameserver hosts with the highest fnv64a(zone+"|"+host) scores,
// best first. The result only depends on the zone name and the host set.
func (s *Service) assignNameservers(zone string) []string {
	type scored struct {
		host  string
		score uint64
	}
	seen := make(map[string]bool)
	var all []scored
	for _, ns := range s.platform.Nameservers {
		if ns.Host == "" || seen[ns.Host] {
			continue
		}
		seen[ns.Host] = true
		h := fnv.New64a()
		h.Write([]byte(zone + "|" + ns.Host))
		all = append(all, scored{host: ns.Host, score: h.Sum64()})
	}
	slices.SortFunc(all, func(a, b scored) int {
		if c := cmp.Compare(b.score, a.score); c != 0 {
			return c
		}
		return strings.Compare(a.host, b.host)
	})
	out := make([]string, 0, nameserversPerZone)
	for _, sc := range all[:min(len(all), nameserversPerZone)] {
		out = append(out, sc.host)
	}
	return out
}

// GetZone returns zone id.
func (s *Service) GetZone(ctx context.Context, id string) (*model.Zone, error) {
	var z *model.Zone
	err := s.store.View(ctx, func(tx store.Tx) error {
		var err error
		z, err = getZone(tx, id)
		return err
	})
	if z != nil {
		z.Settings.Normalize() // zones stored before a setting existed show its default
	}
	return z, err
}

// ListZones returns every zone, ordered by ID.
func (s *Service) ListZones(ctx context.Context) ([]*model.Zone, error) {
	var zones []*model.Zone
	err := s.store.View(ctx, func(tx store.Tx) error {
		var err error
		zones, err = store.List[*model.Zone](tx, model.KindZone, "")
		return err
	})
	for _, z := range zones {
		z.Settings.Normalize()
	}
	return zones, err
}

// UpdateZoneSettings replaces the settings of zone id. version is the
// expected zone version (0 = unconditional). Enabling automatic
// certificates creates the managed apex certificate when the issuer allows
// it (the dev CA at once, ACME once the zone is active).
func (s *Service) UpdateZoneSettings(ctx context.Context, id string, st model.ZoneSettings, version uint64) (*model.Zone, model.Rev, error) {
	if err := checkSettings(&st); err != nil {
		return nil, 0, err
	}
	certID := model.NewID(model.PrefixCertificate)
	var out *model.Zone
	var certCreated bool
	rev, err := s.store.Update(ctx, func(tx store.Tx) error {
		z, err := getZone(tx, id)
		if err != nil {
			return err
		}
		if err := checkVersion(version, z.Version); err != nil {
			return err
		}
		z.Settings = st
		if err := s.dryRunZone(tx, z); err != nil {
			return err
		}
		created, err := s.ensureAutoCert(tx, z, certID)
		if err != nil {
			return err
		}
		if err := touchZone(tx, z); err != nil {
			return err
		}
		out, certCreated = z, created
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	if certCreated {
		s.nudgeCerts()
	}
	return out, rev, nil
}

// DeleteZone deletes zone id together with its records, routes,
// certificates, challenges, rulesets, access configuration, service tokens
// and purge state, in one transaction. version is the expected
// zone version (0 = unconditional). Pools are global and stay.
func (s *Service) DeleteZone(ctx context.Context, id string, version uint64) (model.Rev, error) {
	return s.store.Update(ctx, func(tx store.Tx) error {
		z, err := getZone(tx, id)
		if err != nil {
			return err
		}
		if err := checkVersion(version, z.Version); err != nil {
			return err
		}
		for _, kind := range []string{model.KindRecord, model.KindRoute, model.KindCertificate, model.KindChallenge,
			model.KindRuleset, model.KindAccessConfig, model.KindServiceToken, model.KindPurgeState} {
			if err := deleteScope(tx, kind, z.ID); err != nil {
				return err
			}
		}
		return store.Delete(tx, model.KindZone, z.ID, 0)
	})
}

// deleteScope deletes every document of kind in scope.
func deleteScope(tx store.Tx, kind, scope string) error {
	docs, err := tx.List(kind, scope)
	if err != nil {
		return err
	}
	for _, d := range docs {
		if err := tx.Delete(kind, d.ID, 0); err != nil {
			return err
		}
	}
	return nil
}

// zoneIssuer returns the certificate issuer for z's managed certificates.
func (s *Service) zoneIssuer(z *model.Zone) string {
	if z.Settings.CertIssuer != "" {
		return z.Settings.CertIssuer
	}
	return s.defaultIssuer
}

// autoCertHostnames are the names of a zone's automatic certificate.
func autoCertHostnames(z *model.Zone) []string {
	return []string{z.Name, "*." + z.Name}
}

// ensureAutoCert creates the managed [apex, *.apex] certificate of z with ID
// certID if the zone wants automatic certificates, its issuer can issue now
// (ACME only for active zones, since validation needs the delegation) and
// no managed certificate from that issuer covers exactly those names. It
// reports whether it created one; the caller must then touch the zone.
func (s *Service) ensureAutoCert(tx store.Tx, z *model.Zone, certID string) (bool, error) {
	if !z.Settings.AutoCertificates {
		return false, nil
	}
	issuer := s.zoneIssuer(z)
	if issuer == "acme" && z.Status != model.ZoneActive {
		return false, nil
	}
	want := autoCertHostnames(z)
	existing, err := store.List[*model.Certificate](tx, model.KindCertificate, z.ID)
	if err != nil {
		return false, err
	}
	for _, c := range existing {
		if c.Source == model.CertManaged && c.Issuer == issuer && sameSet(c.Hostnames, want) {
			return false, nil
		}
	}
	c := &model.Certificate{
		Meta:      model.Meta{ID: certID},
		ZoneID:    z.ID,
		Hostnames: want,
		Source:    model.CertManaged,
		Issuer:    issuer,
		Status:    model.CertPending,
		NextTry:   s.now(),
	}
	if err := c.Validate(); err != nil {
		return false, err
	}
	if err := store.Create(tx, model.KindCertificate, c); err != nil {
		return false, err
	}
	return true, nil
}

// sameSet reports whether a and b hold the same names, ignoring order,
// case, trailing dots and duplicates.
func sameSet(a, b []string) bool {
	return slices.Equal(nameSet(a), nameSet(b))
}

// nameSet returns names canonicalised, sorted and de-duplicated.
func nameSet(names []string) []string {
	out := make([]string, 0, len(names))
	for _, n := range names {
		if n = canonName(n); n != "" {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// checkSettings normalises st (filling defaults for zero values) and
// validates it, including that disabled managed WAF rules exist. Errors
// are fields under "settings".
func checkSettings(st *model.ZoneSettings) error {
	st.Normalize()
	ve := &model.ValidationError{}
	if err := st.Validate(); err != nil {
		ve.Merge("settings", err)
		return ve
	}
	if err := compile.CheckSettings(*st); err != nil {
		ve.Merge("settings", err)
		return ve
	}
	return nil
}
