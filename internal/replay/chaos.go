package replay

import (
	"net/http"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Praximations/cloudflare/internal/edge/reqctx"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// FaultFunc decides, for a generation edge builds from cfg, which zone's
// requests fail ("" for none): they panic, or with Generations.Status set
// they are answered with that status.
type FaultFunc func(edge int, cfg *edgeconfig.Config) (panicZone string)

// GenStats is what one edge's generation of one revision did.
type GenStats struct {
	Edge  int
	Rev   uint64
	Built time.Time // first build
	// Builds counts builds of this revision on this edge (a restart or a
	// reload builds it again).
	Builds int
	// Zones is the number of zones in the config (those
	// Generations.CountZone selects).
	Zones int
	// PanicZone is the zone whose requests fail in this generation ("":
	// none): they panic, or are answered Generations.Status.
	PanicZone string
	Requests  atomic.Uint64
	// Panics counts the injected panics, Failures the injected error
	// answers (Generations.Status).
	Panics   atomic.Uint64
	Failures atomic.Uint64
}

type genKey struct {
	edge int
	rev  uint64
}

// Generations is an edge Options.Chaos hook (per edge: Hook) that records
// every generation the edges build and the requests each one serves, sets
// RevHeader on every response, and fails the requests of the zone Fault
// picks (the fault-injection point of the incident replays): they panic,
// or, with Status set, are answered with that status. Safe for concurrent
// use.
type Generations struct {
	// Fault, if set, picks the zone whose requests fail.
	Fault FaultFunc
	// Status, if non-zero, answers the fault zone's requests with this
	// HTTP status (and no X-Edge-Error header) instead of panicking: a
	// fault the edge counts as a 5xx answer but neither as a panic nor as
	// an edge error, so the edge watchdog does not see it.
	Status int
	// CountZone, if set, selects the zones GenStats.Zones counts (by
	// name); nil counts every zone.
	CountZone func(name string) bool

	mu         sync.Mutex
	gens       map[genKey]*GenStats
	firstFault time.Time
}

// NewGenerations returns an empty recorder with fault f (nil: none).
func NewGenerations(f FaultFunc) *Generations {
	return &Generations{Fault: f, gens: map[genKey]*GenStats{}}
}

// Hook returns the Chaos hook of edge i.
func (g *Generations) Hook(i int) func(cfg *edgeconfig.Config, next http.Handler) http.Handler {
	return func(cfg *edgeconfig.Config, next http.Handler) http.Handler {
		st := g.record(i, cfg)
		rev := strconv.FormatUint(cfg.Rev, 10)
		zone, status := st.PanicZone, g.Status
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			st.Requests.Add(1)
			w.Header().Set(RevHeader, rev)
			if zone != "" {
				if info := reqctx.From(r.Context()); info != nil && info.ZoneName == zone {
					g.noteFault()
					if status != 0 {
						st.Failures.Add(1)
						http.Error(w, "replay: injected failure in the requests of zone "+zone, status)
						return
					}
					st.Panics.Add(1)
					panic("replay: injected fault in the requests of zone " + zone)
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

func (g *Generations) record(i int, cfg *edgeconfig.Config) *GenStats {
	zone := ""
	if g.Fault != nil {
		zone = g.Fault(i, cfg)
	}
	zones := 0
	for j := range cfg.Zones {
		if g.CountZone == nil || g.CountZone(cfg.Zones[j].Name) {
			zones++
		}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	k := genKey{i, cfg.Rev}
	st := g.gens[k]
	if st == nil {
		st = &GenStats{Edge: i, Rev: cfg.Rev, Built: time.Now(), Zones: zones, PanicZone: zone}
		g.gens[k] = st
	}
	st.Builds++
	return st
}

func (g *Generations) noteFault() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.firstFault.IsZero() {
		g.firstFault = time.Now()
	}
}

// FirstFault returns when the first injected fault (panic or error
// answer) happened (zero: none).
func (g *Generations) FirstFault() time.Time {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.firstFault
}

// All returns every recorded generation, by edge then revision.
func (g *Generations) All() []*GenStats {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]*GenStats, 0, len(g.gens))
	for _, st := range g.gens {
		out = append(out, st)
	}
	slices.SortFunc(out, func(a, b *GenStats) int {
		if a.Edge != b.Edge {
			return a.Edge - b.Edge
		}
		switch {
		case a.Rev < b.Rev:
			return -1
		case a.Rev > b.Rev:
			return 1
		}
		return 0
	})
	return out
}

// Built returns the generations of revision rev or later, by edge then
// revision.
func (g *Generations) Built(rev uint64) []*GenStats {
	var out []*GenStats
	for _, st := range g.All() {
		if st.Rev >= rev {
			out = append(out, st)
		}
	}
	return out
}

// Edges returns the edges that built a generation for which keep is true,
// sorted.
func (g *Generations) Edges(keep func(*GenStats) bool) []int {
	seen := map[int]bool{}
	var out []int
	for _, st := range g.All() {
		if keep(st) && !seen[st.Edge] {
			seen[st.Edge] = true
			out = append(out, st.Edge)
		}
	}
	return out
}

// FirstBuilt returns when edge first built a revision of at least rev
// (zero: never).
func (g *Generations) FirstBuilt(edge int, rev uint64) time.Time {
	var first time.Time
	for _, st := range g.All() {
		if st.Edge == edge && st.Rev >= rev && (first.IsZero() || st.Built.Before(first)) {
			first = st.Built
		}
	}
	return first
}

// MinZones returns the fewest zones any generation of edge built since
// (and including) the first generation of revision from; -1 if none.
func (g *Generations) MinZones(edge int, from uint64) int {
	n := -1
	for _, st := range g.All() {
		if st.Edge == edge && st.Rev >= from && (n < 0 || st.Zones < n) {
			n = st.Zones
		}
	}
	return n
}

// Requests sums the requests served by the generations for which keep is
// true.
func (g *Generations) Requests(keep func(*GenStats) bool) uint64 {
	var n uint64
	for _, st := range g.All() {
		if keep(st) {
			n += st.Requests.Load()
		}
	}
	return n
}

// RequestsByEdge sums, per edge, the requests served by the generations
// for which keep is true.
func (g *Generations) RequestsByEdge(keep func(*GenStats) bool) map[int]uint64 {
	out := map[int]uint64{}
	for _, st := range g.All() {
		if keep(st) {
			out[st.Edge] += st.Requests.Load()
		}
	}
	return out
}
