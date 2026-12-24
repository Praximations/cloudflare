package control

import (
	"context"
	"time"

	"github.com/Praximations/cloudflare/internal/compile"
	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/store"
)

// ConfigStatus describes config distribution.
type ConfigStatus struct {
	Epoch        string `json:"epoch"`         // store identity
	StoreRev     uint64 `json:"store_rev"`     // latest committed revision
	PublishedRev uint64 `json:"published_rev"` // revision of the config the Hub serves
	Digest       string `json:"digest"`        // content digest of that config
	// LastError is the publisher's last failure; "" once a publish succeeds.
	LastError string `json:"last_error,omitempty"`
	// Edges carries, per edge, the revision the Hub serves it (Target) and
	// the one it runs (Applied).
	Edges []configsync.EdgeState `json:"edges"`
	// Warnings are conditions worth attention that do not stop publishing,
	// e.g. steering kept draining nodes because no active node is left, and
	// managed certificates whose issuance keeps failing (CertWarnings: one
	// line per certificate with its last error, at most maxCertWarnings
	// and a line counting the rest), and connected edges that refused a
	// config or leave out a part of it (edge_configs.go).
	Warnings []string `json:"warnings,omitempty"`
	// Rollout is the staged rollout's state (rollout.go): phase, stable and
	// candidate revisions, lane, stage, held violations, halt reason.
	Rollout *RolloutState `json:"rollout,omitempty"`
}

// runPublisher publishes at start and after every commit until ctx ends.
// The store's Watch channel coalesces bursts, so a slow compile skips
// intermediate revisions. A single goroutine keeps publishes monotonic.
// Before the first publish it restores the stable rollout revision; without
// a saved one it seeds it from the edges once the seeding round ends.
func (s *Service) runPublisher(ctx context.Context) {
	watch := s.store.Watch(ctx)
	var seed <-chan time.Time
	if t := s.rolloutStart(); t != nil {
		defer t.Stop()
		seed = t.C
	}
	s.startPublishing(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-seed:
			seed = nil
			s.rolloutSeed()
		case _, ok := <-watch:
			if !ok {
				return
			}
			s.publish(ctx)
		}
	}
}

// startPublishing makes the first publish of a start, once the saved stable
// revision is loaded. The edges may run what another process compiled, with
// other flags or by another build.
func (s *Service) startPublishing(ctx context.Context) {
	saved := s.hub.Current()
	s.renumberLatest(ctx) // rollout_renumber.go: the latest revision, if edges may run it with other content
	s.publish(ctx)
	s.checkPlatformPending(ctx, saved) // platform_pending.go: a stable one waits for the next write
	s.warnHSTSPending(ctx, saved)      // zone_hsts.go: so does a -zone-hsts change
}

// publish compiles the latest committed state, signs it and hands it to the
// Hub and the rollout controller, which decides which edges run it
// (rollout.go). On failure the Hub keeps the last published config and the
// error is kept for ConfigStatus.
func (s *Service) publish(ctx context.Context) {
	if err := s.passNumbersInUse(ctx); err != nil { // rollout_renumber.go
		if ctx.Err() == nil {
			s.setPublishErr(err)
		}
		return
	}
	in, err := s.loadInput(ctx)
	if err != nil {
		if ctx.Err() == nil {
			s.setPublishErr(err)
		}
		return
	}
	if cur := s.hub.Current(); cur != nil && cur.Epoch == in.Epoch && cur.Rev >= uint64(in.Rev) {
		s.releaseRolloutFile()
		return // already published
	}
	if err := s.blockedErr(uint64(in.Rev)); err != nil {
		s.setPublishErr(err)
		return
	}
	cfg, err := compile.Compile(in)
	if err == nil {
		err = s.signer.sign(cfg) // signing.go: over the final digest
	}
	if err == nil {
		err = s.checkConfigSize(cfg) // purge.go
	}
	if err == nil {
		err = s.rolloutPublish(cfg, in.Challenges) // rollout.go: the Hub retains it, the controller targets it
	}
	if err != nil {
		s.setPublishErr(err)
		return
	}
	s.setPublishErr(nil)
}

// loadInput reads the complete desired state in one snapshot.
func (s *Service) loadInput(ctx context.Context) (*compile.Input, error) {
	in := &compile.Input{Epoch: s.store.Epoch(), Platform: s.platform, PurgeBudget: s.limits.purgeBudget}
	var nodes []*model.Node
	secretFound := false
	err := s.store.View(ctx, func(tx store.Tx) error {
		var err error
		in.Rev = tx.Rev()
		// The challenge secrets of this revision, rotation included (secret.go).
		if secretFound, err = s.loadSecretInput(tx, in); err != nil {
			return err
		}
		if in.Zones, err = store.List[*model.Zone](tx, model.KindZone, ""); err != nil {
			return err
		}
		if in.Records, err = store.List[*model.Record](tx, model.KindRecord, ""); err != nil {
			return err
		}
		if in.Routes, err = store.List[*model.Route](tx, model.KindRoute, ""); err != nil {
			return err
		}
		if in.Pools, err = store.List[*model.Pool](tx, model.KindPool, ""); err != nil {
			return err
		}
		if in.Certs, err = store.List[*model.Certificate](tx, model.KindCertificate, ""); err != nil {
			return err
		}
		if in.Challenges, err = store.List[*model.Challenge](tx, model.KindChallenge, ""); err != nil {
			return err
		}
		if err := loadFeatureInput(tx, in); err != nil { // rulesets, lists, access, tunnels, purges (rulesets.go)
			return err
		}
		nodes, err = store.List[*model.Node](tx, model.KindNode, "")
		return err
	})
	in.Now = s.now()
	if err == nil {
		// Static edge addresses plus those of the fleet's nodes (fleet_nodes.go).
		in.Platform.EdgeAddrs = s.fleetInputs(in.Rev, nodes)
		// Zones' challenge keys derive from the platform secret (secret.go),
		// created here if the store has none yet.
		if !secretFound {
			in.Platform.Secret, err = s.platformSecret(ctx)
		}
	}
	return in, err
}

// setPublishErr records the outcome of a publish attempt.
func (s *Service) setPublishErr(err error) {
	msg := ""
	if err != nil {
		msg = truncate(err.Error(), maxLastErrorLen)
		s.log.Error("publish failed; edges keep the last published config", "err", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.publishErr = msg
}

// ConfigStatus reports the store and published revisions and the state of
// every edge known to the Hub.
func (s *Service) ConfigStatus(ctx context.Context) (ConfigStatus, error) {
	if err := ctx.Err(); err != nil {
		return ConfigStatus{}, err
	}
	st := ConfigStatus{
		Epoch:    s.store.Epoch(),
		StoreRev: uint64(s.store.Rev()),
		Edges:    s.hub.EdgesWithoutSummary(),
	}
	if cur := s.hub.Current(); cur != nil {
		st.PublishedRev = cur.Rev
		st.Digest = cur.Digest
	}
	s.mu.Lock()
	st.LastError = s.publishErr
	s.mu.Unlock()
	st.Warnings = s.fleet.warnings()
	// Certificates whose issuance keeps failing (certificates.go). If the
	// store cannot be read the status still answers, saying so.
	certWarnings, err := s.CertWarnings(ctx)
	switch {
	case ctx.Err() != nil:
		return ConfigStatus{}, ctx.Err()
	case err != nil:
		st.Warnings = append(st.Warnings, truncate("certificate issuance status unavailable: "+err.Error(), maxLastErrorLen))
	default:
		st.Warnings = append(st.Warnings, certWarnings...)
	}
	st.Warnings = append(st.Warnings, originUnverifiedWarnings(s.hub.Current())...) // origin_ca.go
	st.Warnings = append(st.Warnings, s.signer.warnings(len(st.Edges))...)          // signing.go: unsigned_config
	st.Warnings = append(st.Warnings, s.edgeConfigWarnings(ctx, st.Edges)...)       // edge_configs.go
	st.Warnings = append(st.Warnings, s.hstsStatusWarnings(ctx)...)                 // zone_hsts.go
	st.Warnings = append(st.Warnings, s.otherContentWarnings(st.Edges)...)          // rollout_renumber.go
	st.Warnings = append(st.Warnings, s.platformPendingWarnings()...)               // platform_pending.go
	st.Warnings = append(st.Warnings, s.secretWarnings(ctx)...)                     // secret_rotation.go, secret_acme.go
	st.Warnings = append(st.Warnings, s.tunnelKeyWarnings(ctx)...)                  // tunnel_signing_key.go
	ro := s.rolloutState()
	st.Rollout = &ro
	return st, nil
}

// WaitApplied blocks until revision rev has been published and every live
// edge has applied it (see configsync.Hub.WaitApplied), or ctx ends. A
// revision that has not been committed yet is a validation error.
func (s *Service) WaitApplied(ctx context.Context, rev uint64) error {
	if latest := uint64(s.store.Rev()); rev > latest {
		return model.Invalid("rev", "revision %d has not been committed (latest is %d)", rev, latest)
	}
	if rev > 0 {
		have := configsync.Version{Epoch: s.store.Epoch(), Rev: rev - 1}
		if _, err := s.hub.Next(ctx, have); err != nil {
			return err
		}
	}
	return s.hub.WaitApplied(ctx, rev)
}
