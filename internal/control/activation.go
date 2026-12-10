package control

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/store"
)

// Activation checker parameters.
const (
	// checkTimeout bounds one delegation lookup.
	checkTimeout = 30 * time.Second
	// pendingRecheck is the check interval of pending zones after the
	// pendingSchedule offsets; activeRecheck that of active and moved zones.
	pendingRecheck = time.Hour
	activeRecheck  = 24 * time.Hour
)

// pendingSchedule lists the first checks of a pending zone, as offsets from
// its creation.
var pendingSchedule = []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute}

// runActivation checks zone delegations on their schedule until ctx ends.
func (s *Service) runActivation(ctx context.Context) {
	tick := time.NewTicker(s.activationTick)
	defer tick.Stop()
	for {
		s.activationRound(ctx)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// activationRound checks every zone whose next check is due.
func (s *Service) activationRound(ctx context.Context) {
	zones, err := s.ListZones(ctx)
	if err != nil {
		if ctx.Err() == nil {
			s.log.Error("activation: listing zones failed", "err", err)
		}
		return
	}
	s.forgetChecks(zones)
	for _, z := range zones {
		if ctx.Err() != nil {
			return
		}
		if s.now().Before(nextCheck(z, s.lastCheck(z))) {
			continue
		}
		if _, err := s.checkZone(ctx, z.ID); err != nil && ctx.Err() == nil && !errors.Is(err, store.ErrNotFound) {
			s.log.Warn("activation: check failed", "zone", z.Name, "err", err)
		}
	}
}

// nextCheck returns when zone z is next due for a delegation check, given
// the time of its last check (zero if never). Pending zones are checked 1,
// 5 and 15 minutes after creation, then hourly; active and moved zones
// daily.
func nextCheck(z *model.Zone, last time.Time) time.Time {
	if z.Status != model.ZonePending {
		base := last
		if base.IsZero() && z.ActivatedAt != nil {
			base = *z.ActivatedAt
		}
		if base.IsZero() {
			base = z.CreatedAt
		}
		return base.Add(activeRecheck)
	}
	since := time.Duration(-1)
	if !last.IsZero() {
		since = last.Sub(z.CreatedAt)
	}
	for _, off := range pendingSchedule {
		if since < off {
			return z.CreatedAt.Add(off)
		}
	}
	return last.Add(pendingRecheck)
}

// lastCheck returns when zone z was last checked: in this process if it
// was, else as recorded on the zone.
func (s *Service) lastCheck(z *model.Zone) time.Time {
	s.mu.Lock()
	t, ok := s.lastChecked[z.ID]
	s.mu.Unlock()
	switch {
	case ok:
		return t
	case z.LastCheckAt != nil:
		return *z.LastCheckAt
	}
	return time.Time{}
}

// forgetChecks drops check times of zones that no longer exist.
func (s *Service) forgetChecks(zones []*model.Zone) {
	live := make(map[string]bool, len(zones))
	for _, z := range zones {
		live[z.ID] = true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for id := range s.lastChecked {
		if !live[id] {
			delete(s.lastChecked, id)
		}
	}
}

// CheckActivation checks the delegation of zone id now and applies the
// result: a pending or moved zone whose parent delegates to exactly its
// assigned nameservers becomes active; an active zone whose delegation
// differs becomes moved. A failed lookup changes no status. It returns
// ErrForbidden when no DelegationChecker is configured.
func (s *Service) CheckActivation(ctx context.Context, id string) (*model.Zone, error) {
	if s.checkDelegation == nil {
		return nil, fmt.Errorf("%w: delegation checks are disabled", ErrForbidden)
	}
	return s.checkZone(ctx, id)
}

// checkZone looks up zone id's delegation and records the outcome.
func (s *Service) checkZone(ctx context.Context, id string) (*model.Zone, error) {
	z, err := s.GetZone(ctx, id)
	if err != nil {
		return nil, err
	}
	cctx, cancel := context.WithTimeout(ctx, checkTimeout)
	got, lookupErr := s.checkDelegation(cctx, z.Name)
	cancel()
	if lookupErr != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	now := s.now()
	s.mu.Lock()
	s.lastChecked[z.ID] = now
	s.mu.Unlock()

	match := lookupErr == nil && sameSet(got, z.Nameservers)
	text := checkText(z, got, lookupErr)
	certID := model.NewID(model.PrefixCertificate)
	var out *model.Zone
	var certCreated bool
	var rescheduled int
	_, err = s.store.Update(ctx, func(tx store.Tx) error {
		cur, err := getZone(tx, id)
		if err != nil {
			return err
		}
		wasActive := cur.Status == model.ZoneActive
		changed := applyCheck(cur, lookupErr == nil, match, text, now)
		rescheduled = 0
		if !wasActive && cur.Status == model.ZoneActive {
			if rescheduled, err = s.rescheduleOnActivation(tx, cur, now); err != nil {
				return err
			}
		}
		created, err := s.ensureAutoCert(tx, cur, certID)
		if err != nil {
			return err
		}
		out, certCreated = cur, created
		switch {
		case created:
			return touchZone(tx, cur)
		case changed:
			// Status and check results are not compiled.
			return store.Update(tx, model.KindZone, cur)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if certCreated || rescheduled > 0 {
		s.nudgeCerts()
	}
	return out, nil
}

// rescheduleOnActivation makes the managed ACME certificates of zone z,
// which has just become active, that want issuance due at once with their
// attempt count reset, in tx (the activation's transaction): failures
// before the delegation (http-01 for a name not yet pointed at the edges)
// say nothing about dns-01, which can pass now. A certificate that waited
// for the delegation (delegationWait) loses that note. Certificates being
// issued are left alone: recordFailure does the same for an attempt in
// flight at the activation (activatedDuring). It returns how many
// certificates changed.
//
// The certificate manager also notices activations (certSchedule), but
// only by comparing zones between its rounds, in memory: before this ran
// in the activation's transaction, a control-plane restart between an
// activation and the manager's next round lost the reset, and the
// certificate kept its backoff (up to retryMax) although dns-01 would now
// pass.
func (s *Service) rescheduleOnActivation(tx store.Tx, z *model.Zone, now time.Time) (int, error) {
	list, err := store.List[*model.Certificate](tx, model.KindCertificate, z.ID)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, c := range list {
		if c.ZoneID != z.ID || c.Source != model.CertManaged || c.Issuer != acmeIssuerName ||
			!wantsIssuance(c, z.Status, now) || s.isInFlight(c.ID) {
			continue
		}
		if c.Attempts == 0 && !c.NextTry.After(now) && c.LastError != delegationWait {
			continue // already due
		}
		c.Attempts = 0
		c.NextTry = now
		if c.LastError == delegationWait {
			c.LastError = ""
		}
		// Scheduling fields are not compiled, so the zone is not touched.
		if err := store.Update(tx, model.KindCertificate, c); err != nil {
			return 0, err
		}
		n++
	}
	return n, nil
}

// applyCheck applies a delegation check result to z and reports whether z
// changed. The check text and time are only updated when the text changes,
// so that repeated identical results do not write to the store.
func applyCheck(z *model.Zone, ok, match bool, text string, now time.Time) bool {
	changed := false
	switch {
	case match && z.Status != model.ZoneActive:
		z.Status = model.ZoneActive
		z.ActivatedAt = &now
		changed = true
	case ok && !match && z.Status == model.ZoneActive:
		z.Status = model.ZoneMoved
		changed = true
	}
	if z.LastCheck != text {
		z.LastCheck = text
		z.LastCheckAt = &now
		changed = true
	}
	return changed
}

// checkText describes a delegation check result for humans.
func checkText(z *model.Zone, got []string, err error) string {
	want := strings.Join(nameSet(z.Nameservers), ", ")
	switch {
	case err != nil:
		return truncate("delegation lookup failed: "+err.Error(), maxLastErrorLen)
	case sameSet(got, z.Nameservers):
		return "the parent zone delegates to the assigned nameservers (" + want + ")"
	case len(nameSet(got)) == 0:
		return "the parent zone has no delegation for " + z.Name + "; expected " + want
	}
	return truncate("the parent zone delegates to "+strings.Join(nameSet(got), ", ")+"; expected "+want, maxLastErrorLen)
}

// ForceActivate marks zone id active without checking its delegation. It
// is only available in dev mode (ErrForbidden otherwise).
func (s *Service) ForceActivate(ctx context.Context, id string) (*model.Zone, model.Rev, error) {
	if !s.devMode {
		return nil, 0, fmt.Errorf("%w: force activation is only available in dev mode", ErrForbidden)
	}
	certID := model.NewID(model.PrefixCertificate)
	var out *model.Zone
	var certCreated bool
	var rescheduled int
	rev, err := s.store.Update(ctx, func(tx store.Tx) error {
		z, err := getZone(tx, id)
		if err != nil {
			return err
		}
		changed := z.Status != model.ZoneActive
		rescheduled = 0
		if changed {
			now := s.now()
			z.Status = model.ZoneActive
			z.ActivatedAt = &now
			z.LastCheck = "activated without a delegation check (dev mode)"
			z.LastCheckAt = &now
			if rescheduled, err = s.rescheduleOnActivation(tx, z, now); err != nil {
				return err
			}
		}
		created, err := s.ensureAutoCert(tx, z, certID)
		if err != nil {
			return err
		}
		out, certCreated = z, created
		switch {
		case created:
			return touchZone(tx, z)
		case changed:
			return store.Update(tx, model.KindZone, z)
		}
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	if certCreated || rescheduled > 0 {
		s.nudgeCerts()
	}
	return out, rev, nil
}
