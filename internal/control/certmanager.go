package control

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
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
	// maxConcurrentIssuances bounds parallel Issue calls. An ACME issuance
	// mostly waits: for a staged rollout of its challenges to every live
	// edge, then for the CA. Issuances in flight together share rollouts
	// (a revision carries the whole state), so a small bound would issue a
	// batch of new zones' certificates a few per rollout, 6 to 19 minutes
	// each on the normal lane (the former bound of 2 took hours for a few
	// dozen zones). 16 keeps such a batch moving while bounding goroutines,
	// ACME orders and challenge material in flight.
	maxConcurrentIssuances = 16
	// issueTimeout bounds one issuance. An ACME issuance waits until every
	// live edge serves its challenges, and on a staged rollout lane that is
	// a full rollout, possibly queued behind one in flight (the release
	// train). Against Pebble on a scaled-down normal lane
	// (TestACMEPebbleStagedRollout), the automatic certificate's challenges
	// waited for the zone's activation rollout and then their own: at the
	// default 2-minute bakes, 12 minutes and more before the CA validates
	// anything, beyond the former 10-minute bound.
	issueTimeout = 30 * time.Minute
	// writeTimeout bounds recording an issuance result, which happens even
	// while shutting down so that a certificate obtained is not lost.
	writeTimeout = 10 * time.Second
	// retryBase and retryMax bound the exponential retry backoff.
	retryBase = time.Minute
	retryMax  = 24 * time.Hour
	// retryJitter is the relative jitter applied to retry delays (±10%).
	retryJitter = 0.1
	// warnAttempts is the number of failed attempts in a row from which a
	// managed certificate's issuance is reported as failing: logged at
	// ERROR instead of WARN, and listed by CertWarnings.
	warnAttempts = 3
)

// acmeIssuerName is the name of the ACME issuer (certs.ACMEIssuer.Name).
const acmeIssuerName = "acme"

// delegationWait is the LastError of an ACME certificate that waits for its
// zone's delegation (awaitingDelegation).
const delegationWait = "waiting for the zone to be delegated to the platform's nameservers: " +
	"a wildcard name needs the dns-01 challenge, which the CA can only see once the zone is active"

// awaitingDelegation reports whether managed certificate c cannot be issued
// before its zone (status zs) is active: an ACME certificate with a
// wildcard name needs dns-01 (RFC 8555 section 7.1.3), answered by the
// platform's DNS, which a CA only reaches through the zone's delegation.
// Attempting it earlier costs a staged rollout and a failed validation at
// the CA (which limits those per name), on every retry.
func awaitingDelegation(c *model.Certificate, zs model.ZoneStatus) bool {
	return zs != model.ZoneActive && c.Source == model.CertManaged && c.Issuer == acmeIssuerName &&
		slices.ContainsFunc(c.Hostnames, func(h string) bool { return strings.HasPrefix(h, "*.") })
}

// challengePrefs returns the ACME challenge preference for a certificate
// of a zone with status zs. In a zone delegated to the platform (active)
// dns-01 comes first: it works for wildcards and needs no name pointed at
// the edges. In a zone that is not (pending, moved) the platform's DNS is
// not the zone's on the public internet, so a CA cannot see a dns-01
// record there: http-01 comes first, answered by the edges for names that
// already point at them; dns-01 stays as the fallback. A wildcard needs
// dns-01, so a wildcard certificate is not attempted before the zone is
// active (awaitingDelegation).
func challengePrefs(zs model.ZoneStatus) []string {
	if zs == model.ZoneActive {
		return []string{"dns-01", "http-01"}
	}
	return []string{"http-01", "dns-01"}
}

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
	var seen activations
	tick := time.NewTicker(s.certInterval)
	defer tick.Stop()
	for {
		s.certRound(ctx, &wg, sem, &seen)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case <-s.certNudge:
		}
	}
}

// certRound does one pass: housekeeping, adjusting ACME certificates to
// their zones' delegation (seen is the state kept between rounds), then
// starting issuances for due certificates while issuance slots are free.
func (s *Service) certRound(ctx context.Context, wg *sync.WaitGroup, sem chan struct{}, seen *activations) {
	now := s.now()
	if err := s.certHousekeeping(ctx, now); err != nil && ctx.Err() == nil {
		s.log.Error("certificate housekeeping failed", "err", err)
	}
	if err := s.certSchedule(ctx, now, seen); err != nil && ctx.Err() == nil {
		s.log.Error("certificate scheduling failed", "err", err)
	}
	due, err := s.dueCerts(ctx, now)
	if err != nil {
		if ctx.Err() == nil {
			s.log.Error("listing certificates failed", "err", err)
		}
		return
	}
	s.startIssuances(ctx, wg, sem, due)
}

// startIssuances starts an issuance for each of due that is not being
// issued, while slots are free. An attempt may have finished since due was
// read: its outcome is stored before it gives up its claim, so a
// certificate that is not as listed once it is claimed is left to the next
// round. Otherwise the issuer would be asked twice in a row, or for a
// certificate that was just issued.
func (s *Service) startIssuances(ctx context.Context, wg *sync.WaitGroup, sem chan struct{}, due []*model.Certificate) {
	for _, c := range due {
		if !s.claim(c.ID) {
			continue
		}
		if cur, err := s.GetCert(ctx, c.ZoneID, c.ID); err != nil || cur.Version != c.Version {
			s.release(c.ID)
			s.nudgeCerts()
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
// unless their zone has moved away. Each must have reached its NextTry and
// not be awaiting its zone's delegation.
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
			if ok && c.Source == model.CertManaged && !now.Before(c.NextTry) && wantsIssuance(c, zs, now) && !awaitingDelegation(c, zs) {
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

// activations is what the certificate manager remembers between rounds:
// when each active zone was activated, as the previous round saw it.
// Its size is bounded by the number of zones.
type activations struct {
	primed bool                 // a round has recorded the zones
	at     map[string]time.Time // zone ID -> ActivatedAt of an active zone
}

// certSchedule adjusts ACME certificates to their zones' delegation, in one
// transaction that writes only what changes. Certificates being issued are
// left alone.
//   - A certificate awaiting its zone's delegation (awaitingDelegation) is
//     not attempted (dueCerts); its LastError says why, and no attempt is
//     counted.
//   - When a zone has become active since the previous round (seen), its
//     ACME certificates that want issuance are due at once with their
//     attempt count reset: failures before the delegation (http-01 for a
//     name not yet pointed at the edges) say nothing about dns-01, which
//     can pass now. An attempt in flight at the activation is handled by
//     recordFailure. The activations of checkZone and ForceActivate
//     already did this in their own transaction (rescheduleOnActivation),
//     which survives a restart; this catches a zone that became active
//     any other way while the manager runs.
//
// The first round after start only records the zones.
func (s *Service) certSchedule(ctx context.Context, now time.Time, seen *activations) error {
	var next map[string]time.Time
	_, err := s.store.Update(ctx, func(tx store.Tx) error {
		zones, err := store.List[*model.Zone](tx, model.KindZone, "")
		if err != nil {
			return err
		}
		status := make(map[string]model.ZoneStatus, len(zones))
		fresh := make(map[string]bool)
		next = make(map[string]time.Time, len(zones))
		for _, z := range zones {
			status[z.ID] = z.Status
			if z.Status != model.ZoneActive || z.ActivatedAt == nil {
				continue
			}
			next[z.ID] = *z.ActivatedAt
			if seen.primed && !seen.at[z.ID].Equal(*z.ActivatedAt) {
				fresh[z.ID] = true
			}
		}
		list, err := store.List[*model.Certificate](tx, model.KindCertificate, "")
		if err != nil {
			return err
		}
		for _, c := range list {
			zs, ok := status[c.ZoneID]
			if !ok || c.Source != model.CertManaged || c.Issuer != acmeIssuerName || !wantsIssuance(c, zs, now) || s.isInFlight(c.ID) {
				continue
			}
			switch {
			case awaitingDelegation(c, zs):
				if c.LastError == delegationWait {
					continue
				}
				c.LastError = delegationWait
			case fresh[c.ZoneID]:
				if c.Attempts == 0 && !c.NextTry.After(now) && c.LastError != delegationWait {
					continue
				}
				c.Attempts = 0
				c.NextTry = now
				if c.LastError == delegationWait {
					c.LastError = ""
				}
			default:
				continue
			}
			// Scheduling fields are not compiled, so the zone is not touched.
			if err := store.Update(tx, model.KindCertificate, c); err != nil {
				return err
			}
		}
		return nil
	})
	if err == nil {
		seen.primed, seen.at = true, next
	}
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
// caused by shutdown is not recorded. From the warnAttempts-th failure in
// a row on, the failure is logged at ERROR.
func (s *Service) issueCert(ctx context.Context, c *model.Certificate) {
	log := s.log.With("cert", c.ID, "zone", c.ZoneID, "issuer", c.Issuer)
	ictx, cancel := context.WithTimeout(ctx, issueTimeout)
	res, began, err := s.issue(ictx, c)
	cancel()
	if err != nil && ctx.Err() != nil {
		return
	}
	wctx, wcancel := context.WithTimeout(context.WithoutCancel(ctx), writeTimeout)
	defer wcancel()
	if err != nil {
		level := slog.LevelWarn
		if c.Attempts+1 >= warnAttempts {
			level = slog.LevelError
		}
		log.Log(wctx, level, "certificate issuance failed", "attempt", c.Attempts+1, "hostnames", c.Hostnames, "err", err)
		err = s.recordFailure(wctx, c, began, err)
	} else {
		log.Info("certificate issued", "not_after", res.notAfter)
		err = s.recordSuccess(wctx, c, res)
	}
	if err != nil {
		log.Error("recording issuance result failed", "err", err)
	}
}

// issue asks c's issuer for a certificate with a fresh key. began is the
// status of c's zone the issuer was asked under (its challenge
// preference), or "" if the issuer was not asked.
func (s *Service) issue(ctx context.Context, c *model.Certificate) (_ *issued, began model.ZoneStatus, _ error) {
	iss := s.issuer(c.Issuer)
	if iss == nil {
		return nil, "", fmt.Errorf("issuer %q is not registered", c.Issuer)
	}
	var zone *model.Zone
	err := s.store.View(ctx, func(tx store.Tx) error {
		var err error
		zone, err = getZone(tx, c.ZoneID)
		return err
	})
	if err != nil {
		return nil, "", err
	}
	key, err := certs.GenerateKey()
	if err != nil {
		return nil, "", err
	}
	began = zone.Status
	res, err := iss.Issue(ctx, certs.IssueRequest{
		Hostnames:  c.Hostnames,
		Key:        key,
		Challenges: challengePrefs(zone.Status),
	})
	if err != nil {
		return nil, began, err
	}
	if res == nil || len(res.ChainDER) == 0 {
		return nil, began, errors.New("issuer returned no certificate")
	}
	leaf, err := x509.ParseCertificate(res.ChainDER[0])
	if err != nil {
		return nil, began, fmt.Errorf("issuer returned an invalid certificate: %w", err)
	}
	if !res.NotAfter.After(res.NotBefore) {
		return nil, began, errors.New("issuer returned an empty validity period")
	}
	keyPEM, err := certs.EncodeKeyPEM(key)
	if err != nil {
		return nil, began, err
	}
	return &issued{
		chainPEM:  string(certs.EncodeChainPEM(res.ChainDER)),
		keyPEM:    string(keyPEM),
		notBefore: res.NotBefore.UTC(),
		notAfter:  res.NotAfter.UTC(),
		sha256:    certs.Fingerprint(leaf),
	}, began, nil
}

// recordSuccess stores res on certificate c unless c was deleted or asks
// for another certificate (names or issuer) since it was picked; then the
// next round re-evaluates it. A change of scheduling fields alone, such as
// RenewCert during the issuance, keeps the result: it is the fresh
// certificate that was asked for, and dropping it would order a duplicate
// from the CA.
func (s *Service) recordSuccess(ctx context.Context, c *model.Certificate, res *issued) error {
	_, err := s.store.Update(ctx, func(tx store.Tx) error {
		cur, ok, err := currentCert(tx, c, false)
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
// next one, unless c changed since it was picked. began is the zone status
// the issuer was asked under (see issue). An ACME attempt that began in a
// zone not yet delegated and failed after the zone became active is not
// counted: it used the challenges of an undelegated zone, and the next
// attempt, at once, uses dns-01 (unless the CA asked to wait).
func (s *Service) recordFailure(ctx context.Context, c *model.Certificate, began model.ZoneStatus, cause error) error {
	_, err := s.store.Update(ctx, func(tx store.Tx) error {
		cur, ok, err := currentCert(tx, c, true)
		if !ok || err != nil {
			return err
		}
		now := s.now()
		cur.LastError = truncate(cause.Error(), maxLastErrorLen)
		activated, err := activatedDuring(tx, cur, began, cause)
		if err != nil {
			return err
		}
		if activated {
			cur.Attempts = 0
			cur.NextTry = now
		} else {
			cur.Attempts++
			cur.NextTry = now.Add(retryDelay(cur.Attempts, cause, rand.Float64()))
		}
		// Retry bookkeeping is not compiled, so the zone is not touched.
		return store.Update(tx, model.KindCertificate, cur)
	})
	return err
}

// activatedDuring reports whether ACME certificate c's zone became active
// during an attempt that began under zone status began and failed with
// cause, and the CA did not ask to wait (certs.RetryAfterError).
func activatedDuring(tx store.Tx, c *model.Certificate, began model.ZoneStatus, cause error) (bool, error) {
	var ra *certs.RetryAfterError
	if c.Issuer != acmeIssuerName || began == "" || began == model.ZoneActive || (errors.As(cause, &ra) && ra.After > 0) {
		return false, nil
	}
	z, err := getZone(tx, c.ZoneID)
	if err != nil {
		return false, err
	}
	return z.Status == model.ZoneActive, nil
}

// currentCert re-reads certificate c. ok is false (with a nil error) when
// it was deleted, or now asks for another certificate (source, issuer or
// names), or, if exact, was modified in any way since c was read.
func currentCert(tx store.Tx, c *model.Certificate, exact bool) (cur *model.Certificate, ok bool, err error) {
	cur, err = store.Get[*model.Certificate](tx, model.KindCertificate, c.ID)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return nil, false, nil
	case err != nil:
		return nil, false, err
	case exact && cur.Version != c.Version:
		return nil, false, nil
	case cur.Source != c.Source || cur.Issuer != c.Issuer || !slices.Equal(cur.Hostnames, c.Hostnames):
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
