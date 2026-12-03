package control

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Praximations/cloudflare/internal/certs"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/store"
)

// Certificate manager limits.
const (
	// maxConcurrentIssuances bounds parallel Issue calls.
	maxConcurrentIssuances = 2
	// issueTimeout bounds one issuance (ACME orders can take minutes).
	issueTimeout = 10 * time.Minute
	// writeTimeout bounds recording an issuance result, which happens even
	// while shutting down so that a certificate obtained is not lost.
	writeTimeout = 10 * time.Second
	// retryBase and retryMax bound the exponential retry backoff.
	retryBase = time.Minute
	retryMax  = 24 * time.Hour
	// retryJitter is the relative jitter applied to retry delays (±10%).
	retryJitter = 0.1
)

// challengePrefs is the ACME challenge preference: dns-01 works for
// wildcards and needs no reachable origin.
var challengePrefs = []string{"dns-01", "http-01"}

// nudgeCerts wakes the certificate manager without blocking.
func (s *Service) nudgeCerts() {
	select {
	case s.certNudge <- struct{}{}:
	default:
	}
}

// runCertManager issues and renews managed certificates until ctx ends: at
// start, every CertLoopInterval and whenever nudged. It returns only after
// every issuance it started has finished.
func (s *Service) runCertManager(ctx context.Context) {
	var wg sync.WaitGroup
	defer wg.Wait()
	sem := make(chan struct{}, maxConcurrentIssuances)
	tick := time.NewTicker(s.certInterval)
	defer tick.Stop()
	for {
		s.certRound(ctx, &wg, sem)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case <-s.certNudge:
		}
	}
}

// certRound does one pass: housekeeping, then starting issuances for due
// certificates while issuance slots are free.
func (s *Service) certRound(ctx context.Context, wg *sync.WaitGroup, sem chan struct{}) {
	now := s.now()
	if err := s.certHousekeeping(ctx, now); err != nil && ctx.Err() == nil {
		s.log.Error("certificate housekeeping failed", "err", err)
	}
	due, err := s.dueCerts(ctx, now)
	if err != nil {
		if ctx.Err() == nil {
			s.log.Error("listing certificates failed", "err", err)
		}
		return
	}
	for _, c := range due {
		if !s.claim(c.ID) {
			continue
		}
		select {
		case sem <- struct{}{}:
		default:
			s.release(c.ID)
			return // all slots busy; a finishing issuance nudges the loop
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer s.nudgeCerts()
			defer s.release(c.ID)
			defer func() { <-sem }()
			s.issueCert(ctx, c)
		}()
	}
}

// claim marks certificate id as being issued; it reports false if it
// already was.
func (s *Service) claim(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.inFlight[id] {
		return false
	}
	s.inFlight[id] = true
	return true
}

// release clears the in-flight mark of certificate id.
func (s *Service) release(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.inFlight, id)
}

// isInFlight reports whether certificate id is being issued.
func (s *Service) isInFlight(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inFlight[id]
}

// dueCerts returns the managed certificates to issue at now, earliest
// NextTry first: pending ones, and active or expired ones past RenewAfter
// unless their zone has moved away. Each must have reached its NextTry.
func (s *Service) dueCerts(ctx context.Context, now time.Time) ([]*model.Certificate, error) {
	var due []*model.Certificate
	err := s.store.View(ctx, func(tx store.Tx) error {
		zones, err := store.List[*model.Zone](tx, model.KindZone, "")
		if err != nil {
			return err
		}
		status := make(map[string]model.ZoneStatus, len(zones))
		for _, z := range zones {
			status[z.ID] = z.Status
		}
		all, err := store.List[*model.Certificate](tx, model.KindCertificate, "")
		if err != nil {
			return err
		}
		for _, c := range all {
			zs, ok := status[c.ZoneID]
			if ok && c.Source == model.CertManaged && !now.Before(c.NextTry) && wantsIssuance(c, zs, now) {
				due = append(due, c)
			}
		}
		return nil
	})
	slices.SortFunc(due, func(a, b *model.Certificate) int {
		if c := a.NextTry.Compare(b.NextTry); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	return due, err
}

// wantsIssuance reports whether managed certificate c needs a new
// certificate at now. Renewals are skipped in zones that moved away.
func wantsIssuance(c *model.Certificate, zs model.ZoneStatus, now time.Time) bool {
	switch c.Status {
	case model.CertPending:
		return true
	case model.CertActive, model.CertExpired:
		return zs != model.ZoneMoved && !now.Before(c.RenewAfter)
	}
	return false
}

// certHousekeeping marks active certificates past NotAfter as expired and
// deletes expired challenges, in one transaction.
func (s *Service) certHousekeeping(ctx context.Context, now time.Time) error {
	_, err := s.store.Update(ctx, func(tx store.Tx) error {
		list, err := store.List[*model.Certificate](tx, model.KindCertificate, "")
		if err != nil {
			return err
		}
		for _, c := range list {
			if c.Status != model.CertActive || c.NotAfter.IsZero() || !now.After(c.NotAfter) || s.isInFlight(c.ID) {
				continue
			}
			c.Status = model.CertExpired
			// Status is not compiled (expired certificates stay servable as a
			// last resort), so the zone is not touched.
			if err := store.Update(tx, model.KindCertificate, c); err != nil {
				return err
			}
		}
		return deleteExpiredChallenges(tx, now)
	})
	return err
}

// deleteExpiredChallenges deletes challenges expired at now and touches
// each affected zone once.
func deleteExpiredChallenges(tx store.Tx, now time.Time) error {
	chs, err := store.List[*model.Challenge](tx, model.KindChallenge, "")
	if err != nil {
		return err
	}
	touched := make(map[string]bool)
	for _, c := range chs {
		if now.Before(c.ExpiresAt) {
			continue
		}
		if err := store.Delete(tx, model.KindChallenge, c.ID, 0); err != nil {
			return err
		}
		touched[c.ZoneID] = true
	}
	for _, id := range slices.Sorted(maps.Keys(touched)) {
		z, err := getZone(tx, id)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		if err := touchZone(tx, z); err != nil {
			return err
		}
	}
	return nil
}

// issued is the result of a successful issuance, ready to store.
type issued struct {
	chainPEM  string
	keyPEM    string
	notBefore time.Time
	notAfter  time.Time
	sha256    string
}

// issueCert obtains a certificate for c and records the outcome. A failure
// caused by shutdown is not recorded.
func (s *Service) issueCert(ctx context.Context, c *model.Certificate) {
	log := s.log.With("cert", c.ID, "zone", c.ZoneID, "issuer", c.Issuer)
	ictx, cancel := context.WithTimeout(ctx, issueTimeout)
	res, err := s.issue(ictx, c)
	cancel()
	if err != nil && ctx.Err() != nil {
		return
	}
	wctx, wcancel := context.WithTimeout(context.WithoutCancel(ctx), writeTimeout)
	defer wcancel()
	if err != nil {
		log.Warn("certificate issuance failed", "attempt", c.Attempts+1, "err", err)
		err = s.recordFailure(wctx, c, err)
	} else {
		log.Info("certificate issued", "not_after", res.notAfter)
		err = s.recordSuccess(wctx, c, res)
	}
	if err != nil {
		log.Error("recording issuance result failed", "err", err)
	}
}

// issue asks c's issuer for a certificate with a fresh key.
func (s *Service) issue(ctx context.Context, c *model.Certificate) (*issued, error) {
	iss := s.issuer(c.Issuer)
	if iss == nil {
		return nil, fmt.Errorf("issuer %q is not registered", c.Issuer)
	}
	key, err := certs.GenerateKey()
	if err != nil {
		return nil, err
	}
	res, err := iss.Issue(ctx, certs.IssueRequest{
		Hostnames:  c.Hostnames,
		Key:        key,
		Challenges: challengePrefs,
	})
	if err != nil {
		return nil, err
	}
	if res == nil || len(res.ChainDER) == 0 {
		return nil, errors.New("issuer returned no certificate")
	}
	leaf, err := x509.ParseCertificate(res.ChainDER[0])
	if err != nil {
		return nil, fmt.Errorf("issuer returned an invalid certificate: %w", err)
	}
	if !res.NotAfter.After(res.NotBefore) {
		return nil, errors.New("issuer returned an empty validity period")
	}
	keyPEM, err := certs.EncodeKeyPEM(key)
	if err != nil {
		return nil, err
	}
	return &issued{
		chainPEM:  string(certs.EncodeChainPEM(res.ChainDER)),
		keyPEM:    string(keyPEM),
		notBefore: res.NotBefore.UTC(),
		notAfter:  res.NotAfter.UTC(),
		sha256:    certs.Fingerprint(leaf),
	}, nil
}

// recordSuccess stores res on certificate c unless c changed since it was
// picked (then the next round re-evaluates it).
func (s *Service) recordSuccess(ctx context.Context, c *model.Certificate, res *issued) error {
	_, err := s.store.Update(ctx, func(tx store.Tx) error {
		cur, ok, err := unchangedCert(tx, c)
		if !ok || err != nil {
			return err
		}
		lifetime := res.notAfter.Sub(res.notBefore)
		cur.ChainPEM = res.chainPEM
		cur.KeyPEM = res.keyPEM
		cur.NotBefore = res.notBefore
		cur.NotAfter = res.notAfter
		cur.RenewAfter = res.notAfter.Add(-lifetime / 3)
		cur.SHA256 = res.sha256
		cur.Status = model.CertActive
		cur.Attempts = 0
		cur.NextTry = time.Time{}
		cur.LastError = ""
		if err := store.Update(tx, model.KindCertificate, cur); err != nil {
			return err
		}
		z, err := getZone(tx, cur.ZoneID)
		if err != nil {
			return err
		}
		return touchZone(tx, z)
	})
	return err
}

// recordFailure counts a failed attempt on certificate c and schedules the
// next one, unless c changed since it was picked.
func (s *Service) recordFailure(ctx context.Context, c *model.Certificate, cause error) error {
	_, err := s.store.Update(ctx, func(tx store.Tx) error {
		cur, ok, err := unchangedCert(tx, c)
		if !ok || err != nil {
			return err
		}
		cur.Attempts++
		cur.NextTry = s.now().Add(retryDelay(cur.Attempts, cause, rand.Float64()))
		cur.LastError = truncate(cause.Error(), maxLastErrorLen)
		// Retry bookkeeping is not compiled, so the zone is not touched.
		return store.Update(tx, model.KindCertificate, cur)
	})
	return err
}

// unchangedCert re-reads certificate c. ok is false (with a nil error) when
// it was deleted or modified since c was read.
func unchangedCert(tx store.Tx, c *model.Certificate) (cur *model.Certificate, ok bool, err error) {
	cur, err = store.Get[*model.Certificate](tx, model.KindCertificate, c.ID)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return nil, false, nil
	case err != nil:
		return nil, false, err
	case cur.Version != c.Version:
		return nil, false, nil
	}
	return cur, true, nil
}

// retryDelay is the wait before attempt number attempts+1: the CA's
// Retry-After hint if cause carries one, else min(24h, 1m*2^(attempts-1))
// with ±10% jitter. u is a uniform random number in [0, 1).
func retryDelay(attempts int, cause error, u float64) time.Duration {
	var ra *certs.RetryAfterError
	if errors.As(cause, &ra) && ra.After > 0 {
		return ra.After
	}
	d := retryMax
	if attempts >= 1 && attempts <= 12 { // 2^11 minutes > 24h
		d = min(retryMax, retryBase<<(attempts-1))
	}
	jitter := 1 + retryJitter*(2*u-1)
	return time.Duration(float64(d) * jitter)
}
