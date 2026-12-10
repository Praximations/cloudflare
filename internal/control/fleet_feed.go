package control

import (
	"cmp"
	"context"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/store"
)

// The health feed (contract C4). Every FeedInterval the fleet loop lists
// the nodes with addresses whose edge the Hub does not see as live (edge ID
// = node ID), whatever their state, and publishes them as Feed.Down, so
// edge DNS stops handing them out without waiting for a staged config
// rollout. Down only masks addresses, so listing a draining or disabled
// node is harmless, and it keeps a dead node masked on edges whose config
// still has it. Safety:
//
//   - Grace: nothing at all is published during the first LiveWindow after
//     the loop starts (a restarted control plane has not heard from anyone
//     yet, and a feed with a higher Seq would make edges forget the last
//     down list); edges keep their last feed meanwhile (MaxStale 5m > the
//     90s grace). No node is marked down during the first LiveWindow after
//     it enrolled.
//   - Rate limit: at most max(1, ceil(34%)) of the steered nodes (those
//     whose addresses are in steering answers: active nodes and draining
//     ones kept by the floor) are ADDED to Down per minute; the rest wait
//     for later ticks. Nodes outside steering answers are added at once:
//     masking them withdraws no capacity.
//   - Removals: a node seen live again leaves Down at once. A node deleted
//     (or stripped of its addresses) while in Down stays there until every
//     live edge has applied a revision without it.
//   - Heartbeat: the feed is republished (Seq+1) at least every 60s, so
//     edges can tell a fresh feed from a stale one (MaxStale 5m).
//
// Edges enforce answer-set floors on their side (never empty, at least k
// addresses), so even a wrong feed cannot withdraw all capacity.

// runFleet runs the fleet loop until ctx ends.
func (s *Service) runFleet(ctx context.Context) {
	s.startFleet()
	if err := s.refreshAuth(ctx); err != nil && ctx.Err() == nil {
		s.log.Error("fleet: loading the node auth index failed; will retry", "err", err)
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
// heartbeat is due. It also retries loading the auth index if that failed.
func (s *Service) fleetTick(ctx context.Context) {
	if !s.fleet.authReady() {
		if err := s.loadAuth(ctx); err != nil && ctx.Err() == nil {
			s.log.Error("fleet: loading the node auth index failed; will retry", "err", err)
		}
	}
	in := feedInput{now: s.now(), epoch: s.store.Epoch(), edges: s.hub.EdgesWithoutSummary(), liveWindow: s.hub.LiveWindow()}
	err := s.store.View(ctx, func(tx store.Tx) error {
		in.rev = tx.Rev()
		var err error
		in.nodes, err = store.List[*model.Node](tx, model.KindNode, "")
		return err
	})
	if err != nil {
		if ctx.Err() == nil {
			s.log.Error("fleet: listing nodes failed; feed unchanged", "err", err)
		}
		return
	}
	in.steered = steeredNodes(s.platform.EdgeAddrs, in.nodes)
	feed, deferred := s.fleet.nextFeed(in)
	if deferred > 0 {
		s.log.Warn("fleet: down-list additions rate limited", "deferred", deferred)
	}
	if feed != nil {
		s.hub.PublishFeed(feed)
	}
}

// steeredNodes returns the IDs of the nodes whose addresses are in
// steering answers (see steeringAddrs).
func steeredNodes(static []edgeconfig.EdgeAddr, nodes []*model.Node) map[string]bool {
	addrs, _ := steeringAddrs(static, nodes)
	out := make(map[string]bool)
	for _, a := range addrs {
		if a.NodeID != "" {
			out[a.NodeID] = true
		}
	}
	return out
}

// feedInput is what one feed computation looks at.
type feedInput struct {
	now        time.Time
	epoch      string
	rev        model.Rev // store revision nodes were read at
	nodes      []*model.Node
	steered    map[string]bool // steeredNodes
	edges      []configsync.EdgeState
	liveWindow time.Duration
}

// nextFeed computes the down set and returns the feed to publish, or nil
// during the start grace period or if nothing changed and no heartbeat is
// due. deferred counts nodes that should be down but were held back by the
// add rate limit.
func (f *fleetState) nextFeed(in feedInput) (feed *configsync.Feed, deferred int) {
	live := make(map[string]bool, len(in.edges))
	for _, e := range in.edges {
		if e.Live {
			live[e.EdgeID] = true
		}
	}
	now := in.now

	f.mu.Lock()
	defer f.mu.Unlock()
	if now.Before(f.started.Add(in.liveWindow)) {
		return nil, 0 // start grace: edges keep the last feed
	}
	present := make(map[string]bool, len(in.nodes)) // nodes with addresses
	want := make(map[string]bool)
	steered := 0
	for _, n := range in.nodes {
		if n == nil || len(n.Addrs) == 0 {
			continue
		}
		present[n.ID] = true
		if in.steered[n.ID] {
			steered++
		}
		if live[n.ID] || now.Before(n.EnrolledAt.Add(in.liveWindow)) {
			continue
		}
		want[n.ID] = true
	}

	changed := false
	for id := range f.down {
		switch {
		case want[id]:
			delete(f.gone, id) // back with addresses
		case present[id] || live[id]:
			delete(f.down, id) // seen live: removals are immediate
			delete(f.gone, id)
			changed = true
		default:
			// Deleted, or stripped of its addresses: edges on an older
			// revision still have them. Keep masking the node until every
			// live edge runs a revision from after it was seen gone.
			since, ok := f.gone[id]
			if !ok {
				since = in.rev
				f.gone[id] = since
			}
			if appliedEverywhere(in.edges, in.epoch, since) {
				delete(f.down, id)
				delete(f.gone, id)
				changed = true
			}
		}
	}
	f.adds = slices.DeleteFunc(f.adds, func(t time.Time) bool { return now.Sub(t) >= downAddWindow })
	limit := max(1, (steered*downAddPercent+99)/100)
	for _, id := range slices.Sorted(maps.Keys(want)) {
		switch {
		case f.down[id]:
			continue
		case !in.steered[id]:
			// Not in steering answers: masking it withdraws no capacity.
		case len(f.adds) >= limit:
			deferred++
			continue
		default:
			f.adds = append(f.adds, now)
		}
		f.down[id] = true
		changed = true
	}
	if f.evictGone(len(f.down) - configsync.MaxEdges) {
		changed = true
	}

	if !changed && !f.lastFeed.IsZero() && now.Sub(f.lastFeed) < feedHeartbeat {
		return nil, deferred
	}
	f.seq++
	f.lastFeed = now
	return &configsync.Feed{
		Epoch:     in.epoch,
		Seq:       f.seq,
		Generated: now,
		MaxStale:  edgeconfig.Duration(feedMaxStale),
		Down:      slices.Sorted(maps.Keys(f.down)),
	}, deferred
}

// evictGone keeps the down list within what a feed may carry
// (configsync.MaxEdges) by dropping n nodes that are only kept until edges
// catch up, those seen gone first (then by ID). It reports whether it
// dropped any. Callers hold f.mu.
func (f *fleetState) evictGone(n int) bool {
	if n <= 0 || len(f.gone) == 0 {
		return false
	}
	ids := slices.SortedFunc(maps.Keys(f.gone), func(a, b string) int {
		return cmp.Or(cmp.Compare(f.gone[a], f.gone[b]), strings.Compare(a, b))
	})
	for _, id := range ids[:min(n, len(ids))] {
		delete(f.down, id)
		delete(f.gone, id)
	}
	return true
}

// appliedEverywhere reports whether every live edge runs a config of epoch
// at revision rev or later.
func appliedEverywhere(edges []configsync.EdgeState, epoch string, rev model.Rev) bool {
	for _, e := range edges {
		if e.Live && (e.Applied.Epoch != epoch || e.Applied.Rev < uint64(rev)) {
			return false
		}
	}
	return true
}

// FleetFeed returns the current health feed, or nil before the first one.
func (s *Service) FleetFeed() *configsync.Feed { return s.hub.CurrentFeed() }
