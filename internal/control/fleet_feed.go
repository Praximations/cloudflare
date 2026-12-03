package control

import (
	"context"
	"maps"
	"slices"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/store"
)

// The health feed (contract C4). Every FeedInterval the fleet loop lists
// the active nodes with addresses whose edge the Hub does not see as live
// (edge ID = node ID) and publishes them as Feed.Down, so edge DNS stops
// handing them out without waiting for a staged config rollout. Safety:
//
//   - Grace: nobody is marked down during the first LiveWindow after the
//     loop starts (a restarted control plane has not heard from anyone yet),
//     nor a node during the first LiveWindow after it enrolled.
//   - Rate limit: at most max(1, ceil(34%)) of the non-disabled nodes with
//     addresses are ADDED to Down per minute; the rest wait for later
//     ticks. Removals from Down are immediate.
//   - Heartbeat: the feed is republished (Seq+1) at least every 60s, so
//     edges can tell a fresh feed from a stale one (MaxStale 5m).
//
// Edges enforce answer-set floors on their side (never empty, at least k
// addresses), so even a wrong feed cannot withdraw all capacity.

// runFleet runs the fleet loop until ctx ends.
func (s *Service) runFleet(ctx context.Context) {
	s.startFleet()
	if err := s.refreshAuth(ctx); err != nil && ctx.Err() == nil {
		s.log.Error("fleet: loading the node auth index failed; will retry lazily", "err", err)
	}
	tick := time.NewTicker(s.fleet.feedInterval)
	defer tick.Stop()
	for {
		s.fleetTick(ctx)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// startFleet (re)starts the feed grace period and seeds the feed sequence
// so that it keeps increasing across control-plane restarts.
func (s *Service) startFleet() {
	now := s.now()
	seed := uint64(max(0, now.UnixMilli()))
	if cur := s.hub.CurrentFeed(); cur != nil && cur.Epoch == s.store.Epoch() {
		seed = max(seed, cur.Seq)
	}
	f := s.fleet
	f.mu.Lock()
	defer f.mu.Unlock()
	f.started = now
	f.seq = max(f.seq, seed)
	f.lastFeed = time.Time{}
}

// fleetTick recomputes the feed once and publishes it if it changed or a
// heartbeat is due.
func (s *Service) fleetTick(ctx context.Context) {
	var nodes []*model.Node
	err := s.store.View(ctx, func(tx store.Tx) error {
		var err error
		nodes, err = store.List[*model.Node](tx, model.KindNode, "")
		return err
	})
	if err != nil {
		if ctx.Err() == nil {
			s.log.Error("fleet: listing nodes failed; feed unchanged", "err", err)
		}
		return
	}
	feed, deferred := s.fleet.nextFeed(s.now(), s.store.Epoch(), nodes, s.hub.Edges(), s.hub.LiveWindow())
	if deferred > 0 {
		s.log.Warn("fleet: down-list additions rate limited", "deferred", deferred)
	}
	if feed != nil {
		s.hub.PublishFeed(feed)
	}
}

// nextFeed computes the down set at now and returns the feed to publish,
// or nil if nothing changed and no heartbeat is due. deferred counts nodes
// that should be down but were held back by the add rate limit.
func (f *fleetState) nextFeed(now time.Time, epoch string, nodes []*model.Node, edges []configsync.EdgeState, liveWindow time.Duration) (feed *configsync.Feed, deferred int) {
	live := make(map[string]bool, len(edges))
	for _, e := range edges {
		if e.Live {
			live[e.EdgeID] = true
		}
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	inGrace := now.Before(f.started.Add(liveWindow))
	withAddrs := 0
	want := make(map[string]bool)
	for _, n := range nodes {
		if n == nil || len(n.Addrs) == 0 || n.State == model.NodeDisabled {
			continue
		}
		withAddrs++
		if n.State != model.NodeActive || live[n.ID] || inGrace || now.Before(n.EnrolledAt.Add(liveWindow)) {
			continue
		}
		want[n.ID] = true
	}

	changed := false
	for id := range f.down {
		if !want[id] {
			delete(f.down, id) // removals are immediate
			changed = true
		}
	}
	f.adds = slices.DeleteFunc(f.adds, func(t time.Time) bool { return now.Sub(t) >= downAddWindow })
	limit := max(1, (withAddrs*downAddPercent+99)/100)
	for _, id := range slices.Sorted(maps.Keys(want)) {
		if f.down[id] {
			continue
		}
		if len(f.adds) >= limit {
			deferred++
			continue
		}
		f.down[id] = true
		f.adds = append(f.adds, now)
		changed = true
	}

	if !changed && !f.lastFeed.IsZero() && now.Sub(f.lastFeed) < feedHeartbeat {
		return nil, deferred
	}
	f.seq++
	f.lastFeed = now
	return &configsync.Feed{
		Epoch:     epoch,
		Seq:       f.seq,
		Generated: now,
		MaxStale:  edgeconfig.Duration(feedMaxStale),
		Down:      slices.Sorted(maps.Keys(f.down)),
	}, deferred
}

// FleetFeed returns the current health feed, or nil before the first one.
func (s *Service) FleetFeed() *configsync.Feed { return s.hub.CurrentFeed() }
