package control

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/Praximations/cloudflare/internal/certs"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/store"
)

// Certificates returned by the methods below are redacted: they never carry
// the private key.

// CreateManagedCert creates a pending managed certificate for hostnames in
// zone zoneID, to be issued by the certificate manager. Each hostname must
// be the apex or lie below it (wildcards allowed). issuer "" means the
// zone's issuer; it must be registered. An ACME certificate with a
// wildcard name waits until the zone is active (its LastError says so).
func (s *Service) CreateManagedCert(ctx context.Context, zoneID string, hostnames []string, issuer string) (*model.Certificate, model.Rev, error) {
	id := model.NewID(model.PrefixCertificate)
	var out *model.Certificate
	rev, err := s.store.Update(ctx, func(tx store.Tx) error {
		z, err := getZone(tx, zoneID)
		if err != nil {
			return err
		}
		iss := issuer
		if iss == "" {
			iss = s.zoneIssuer(z)
		}
		if s.issuer(iss) == nil {
			return model.Invalid("issuer", "issuer %q is not available", iss)
		}
		names, err := normalizeCertHostnames(z, hostnames)
		if err != nil {
			return err
		}
		c := &model.Certificate{
			Meta:      model.Meta{ID: id},
			ZoneID:    z.ID,
			Hostnames: names,
			Source:    model.CertManaged,
			Issuer:    iss,
			Status:    model.CertPending,
			NextTry:   s.now(),
		}
		if awaitingDelegation(c, z.Status) {
			c.LastError = delegationWait
		}
		if err := c.Validate(); err != nil {
			return err
		}
		if err := store.Create(tx, model.KindCertificate, c); err != nil {
			return err
		}
		out = c
		return touchZone(tx, z)
	})
	if err != nil {
		return nil, 0, err
	}
	s.nudgeCerts()
	return out.Redacted(), rev, nil
}

// normalizeCertHostnames canonicalises hostnames and checks that each is in
// zone z.
func normalizeCertHostnames(z *model.Zone, hostnames []string) ([]string, error) {
	if len(hostnames) == 0 || len(hostnames) > model.MaxCertHostnames {
		return nil, model.Invalid("hostnames", "must list between 1 and %d hostnames", model.MaxCertHostnames)
	}
	out := make([]string, 0, len(hostnames))
	for i, h := range hostnames {
		field := fmt.Sprintf("hostnames[%d]", i)
		n, err := model.NormalizeName(h, model.NameOptions{AllowWildcard: true})
		if err != nil {
			return nil, model.Invalid(field, "%s", err.Error())
		}
		if !model.InZone(n, z.Name) {
			return nil, model.Invalid(field, "%s is not inside zone %s", n, z.Name)
		}
		out = append(out, n)
	}
	return out, nil
}

// UploadCert stores a user-supplied certificate chain (leaf first) and
// private key for zone zoneID. The key must match the leaf, the chain must
// be ordered and currently valid, and every SAN must be in the zone.
// Uploaded certificates are active at once and never renewed.
func (s *Service) UploadCert(ctx context.Context, zoneID, chainPEM, keyPEM string) (*model.Certificate, model.Rev, error) {
	parsed, err := certs.ParseUpload([]byte(chainPEM), []byte(keyPEM), s.now())
	if err != nil {
		return nil, 0, model.Invalid("chain_pem", "%s", err.Error())
	}
	id := model.NewID(model.PrefixCertificate)
	var out *model.Certificate
	rev, err := s.store.Update(ctx, func(tx store.Tx) error {
		z, err := getZone(tx, zoneID)
		if err != nil {
			return err
		}
		for _, h := range parsed.Hostnames {
			if !model.InZone(h, z.Name) {
				return model.Invalid("chain_pem", "certificate name %s is not inside zone %s", h, z.Name)
			}
		}
		c := &model.Certificate{
			Meta:      model.Meta{ID: id},
			ZoneID:    z.ID,
			Hostnames: parsed.Hostnames,
			Source:    model.CertUploaded,
			Status:    model.CertActive,
			ChainPEM:  parsed.ChainPEM,
			KeyPEM:    parsed.KeyPEM,
			NotBefore: parsed.NotBefore.UTC(),
			NotAfter:  parsed.NotAfter.UTC(),
			SHA256:    parsed.SHA256,
		}
		if err := c.Validate(); err != nil {
			return err
		}
		if err := store.Create(tx, model.KindCertificate, c); err != nil {
			return err
		}
		out = c
		return touchZone(tx, z)
	})
	if err != nil {
		return nil, 0, err
	}
	return out.Redacted(), rev, nil
}

// GetCert returns certificate id of zone zoneID.
func (s *Service) GetCert(ctx context.Context, zoneID, id string) (*model.Certificate, error) {
	var out *model.Certificate
	err := s.store.View(ctx, func(tx store.Tx) error {
		c, err := getCert(tx, zoneID, id)
		if err != nil {
			return err
		}
		out = c.Redacted()
		return nil
	})
	return out, err
}

// ListCerts returns the certificates of zone zoneID, ordered by ID.
func (s *Service) ListCerts(ctx context.Context, zoneID string) ([]*model.Certificate, error) {
	var out []*model.Certificate
	err := s.store.View(ctx, func(tx store.Tx) error {
		if _, err := getZone(tx, zoneID); err != nil {
			return err
		}
		list, err := store.List[*model.Certificate](tx, model.KindCertificate, zoneID)
		if err != nil {
			return err
		}
		out = make([]*model.Certificate, 0, len(list))
		for _, c := range list {
			out = append(out, c.Redacted())
		}
		return nil
	})
	return out, err
}

// DeleteCert deletes certificate id of zone zoneID. version is the expected
// version (0 = unconditional).
func (s *Service) DeleteCert(ctx context.Context, zoneID, id string, version uint64) (model.Rev, error) {
	return s.store.Update(ctx, func(tx store.Tx) error {
		cur, err := getCert(tx, zoneID, id)
		if err != nil {
			return err
		}
		if err := checkVersion(version, cur.Version); err != nil {
			return err
		}
		z, err := getZone(tx, zoneID)
		if err != nil {
			return err
		}
		if err := store.Delete(tx, model.KindCertificate, id, cur.Version); err != nil {
			return err
		}
		return touchZone(tx, z)
	})
}

// RenewCert schedules managed certificate id of zone zoneID for issuance
// now: a pending or failed certificate is retried at once with its attempt
// count reset, an active or expired one is renewed. Uploaded certificates
// are never renewed (a validation error). An issuance already in flight
// counts as the renewal: its result is kept. An ACME certificate with a
// wildcard name still waits for the zone's delegation.
func (s *Service) RenewCert(ctx context.Context, zoneID, id string) (*model.Certificate, model.Rev, error) {
	var out *model.Certificate
	rev, err := s.store.Update(ctx, func(tx store.Tx) error {
		c, err := getCert(tx, zoneID, id)
		if err != nil {
			return err
		}
		if c.Source != model.CertManaged {
			return model.Invalid("source", "uploaded certificates are not renewed by the platform")
		}
		now := s.now()
		switch c.Status {
		case model.CertActive, model.CertExpired:
			c.RenewAfter = now
		case model.CertFailed:
			c.Status = model.CertPending
		}
		c.NextTry = now
		c.Attempts = 0
		c.LastError = ""
		z, err := getZone(tx, zoneID)
		if err != nil {
			return err
		}
		if awaitingDelegation(c, z.Status) {
			c.LastError = delegationWait
		}
		// Scheduling fields are not compiled, so the zone is not touched.
		if err := store.Update(tx, model.KindCertificate, c); err != nil {
			return err
		}
		out = c
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	s.nudgeCerts()
	return out.Redacted(), rev, nil
}

// maxCertWarnings bounds the lines CertWarnings returns.
const maxCertWarnings = 20

// CertWarnings describes the managed certificates whose issuance keeps
// failing (warnAttempts or more failed attempts in a row), for the control
// plane's status: one line per certificate in ID order, at most
// maxCertWarnings, then a line counting the rest. Each line names the
// certificate, its hostnames and zone, the attempts, the next try and the
// last error. A certificate that only waits for its zone's delegation
// counts no attempts and is not listed.
func (s *Service) CertWarnings(ctx context.Context) ([]string, error) {
	var out []string
	err := s.store.View(ctx, func(tx store.Tx) error {
		out = nil
		zones, err := store.List[*model.Zone](tx, model.KindZone, "")
		if err != nil {
			return err
		}
		names := make(map[string]string, len(zones))
		for _, z := range zones {
			names[z.ID] = z.Name
		}
		list, err := store.List[*model.Certificate](tx, model.KindCertificate, "")
		if err != nil {
			return err
		}
		more := 0
		for _, c := range list {
			if c.Source != model.CertManaged || c.Attempts < warnAttempts {
				continue
			}
			if len(out) == maxCertWarnings {
				more++
				continue
			}
			out = append(out, truncate(fmt.Sprintf("certificate %s (%s) of zone %s: issuance failed %d times in a row, next try at %s: %s",
				c.ID, strings.Join(c.Hostnames, ", "), names[c.ZoneID], c.Attempts,
				c.NextTry.UTC().Format(time.RFC3339), c.LastError), maxLastErrorLen))
		}
		if more > 0 {
			out = append(out, fmt.Sprintf("and %d more certificates whose issuance keeps failing", more))
		}
		return nil
	})
	return out, err
}

// getCert loads certificate id and checks that it belongs to zone zoneID.
func getCert(tx store.Tx, zoneID, id string) (*model.Certificate, error) {
	c, err := store.Get[*model.Certificate](tx, model.KindCertificate, id)
	if err != nil {
		return nil, err
	}
	if c.ZoneID != zoneID {
		return nil, store.ErrNotFound
	}
	return c, nil
}
