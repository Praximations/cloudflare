package cache

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// View is the immutable cache state for one config snapshot: per-zone
// settings and purge indexes. All mutable state lives in the Runtime.
type View struct {
	rt       *Runtime
	zones    map[string]*zoneCache // by zone ID; only zones with caching on
	warnings []string

	errors atomic.Uint64 // internal errors of requests served by this view
}

// ViewStats are the fault counters of one View: the internal errors (and
// recovered panics) of the requests it served and of the background
// revalidations they started, unlike the process-wide Stats. A composition
// root that keeps several views alive (a new snapshot and the one it
// replaced, whose requests are still in flight) can tell which snapshot a
// fault belongs to. Each error is counted in Stats.Errors too.
type ViewStats struct {
	Errors uint64
}

// Stats returns the fault counters of v.
func (v *View) Stats() ViewStats {
	if v == nil {
		return ViewStats{}
	}
	return ViewStats{Errors: v.errors.Load()}
}

// zoneCache is one zone's compiled cache configuration.
type zoneCache struct {
	id        string
	maxObject int64
	query     queryMode
	swr, sie  time.Duration

	purgedBefore time.Time
	lastPurge    time.Time              // latest At of the targeted purges
	urls         map[string]time.Time   // "host/path[?query]" -> At
	hosts        map[string]time.Time   // host -> At
	tags         map[string]time.Time   // lowercased tag -> At
	prefixes     map[string][]prefixRef // by host; sorted by At, newest first
}

type prefixRef struct {
	value string // "host/path[?query]" prefix
	at    time.Time
}

// Build indexes the cache configuration of cfg. Only structural problems
// (a nil config, two cached zones with one ID) are errors; per-item
// problems are skipped (or resolved conservatively) and reported by Warnings.
func (rt *Runtime) Build(cfg *edgeconfig.Config) (*View, error) {
	if cfg == nil {
		return nil, errors.New("cache: nil config")
	}
	v := &View{rt: rt, zones: make(map[string]*zoneCache)}
	for i := range cfg.Zones {
		z := &cfg.Zones[i]
		if z.Cache == nil {
			continue
		}
		if z.ID == "" || strings.Contains(z.ID, "|") || len(z.ID) > 256 {
			v.warnf("zone %q: invalid ID %q; caching disabled", z.Name, z.ID)
			continue
		}
		if _, dup := v.zones[z.ID]; dup {
			return nil, fmt.Errorf("cache: duplicate zone ID %q", z.ID)
		}
		v.zones[z.ID] = v.buildZone(z.ID, z.Name, z.Cache)
	}
	return v, nil
}

// Warnings returns the per-item problems found by Build.
func (v *View) Warnings() []string { return slices.Clone(v.warnings) }

func (v *View) warnf(format string, args ...any) {
	if len(v.warnings) < maxWarnings {
		v.warnings = append(v.warnings, fmt.Sprintf(format, args...))
	} else if len(v.warnings) == maxWarnings {
		v.warnings = append(v.warnings, "further warnings suppressed")
	}
}

func (v *View) buildZone(id, name string, c *edgeconfig.Cache) *zoneCache {
	z := &zoneCache{
		id:           id,
		maxObject:    c.MaxObjectSize,
		swr:          max(c.StaleWhileRevalidate.D(), 0),
		sie:          max(c.StaleIfError.D(), 0),
		purgedBefore: c.PurgedBefore,
		urls:         make(map[string]time.Time),
		hosts:        make(map[string]time.Time),
		tags:         make(map[string]time.Time),
		prefixes:     make(map[string][]prefixRef),
	}
	switch {
	case z.maxObject == 0:
		z.maxObject = DefaultMaxObjectSize
	case z.maxObject < 0:
		v.warnf("zone %s: negative max_object_size; using %d", name, DefaultMaxObjectSize)
		z.maxObject = DefaultMaxObjectSize
	case z.maxObject > MaxObjectSizeLimit:
		v.warnf("zone %s: max_object_size %d exceeds the limit; using %d", name, z.maxObject, MaxObjectSizeLimit)
		z.maxObject = MaxObjectSizeLimit
	}
	mode, ok := parseQueryMode(c.QueryString)
	if !ok {
		v.warnf("zone %s: unknown query_string %q; using include", name, c.QueryString)
	}
	z.query = mode
	v.buildPurges(z, name, c.Purges)
	return z
}

func (v *View) buildPurges(z *zoneCache, name string, purges []edgeconfig.Purge) {
	count := 0
	for _, p := range purges {
		if p.At.IsZero() {
			v.warnf("zone %s: %s purge without a time ignored", name, p.Kind)
			continue
		}
		switch p.Kind {
		case "url", "prefix", "tag", "host":
		default:
			// An edge that cannot interpret a purge must not keep serving
			// what it may cover: invalidate everything stored before it.
			v.warnf("zone %s: unknown purge kind %q treated as purge everything", name, p.Kind)
			z.purgeAll(p.At)
			continue
		}
		for _, val := range p.Values {
			if count >= maxPurgeValues {
				if count == maxPurgeValues {
					v.warnf("zone %s: more than %d purge values; excess treated as purge everything", name, maxPurgeValues)
				}
				count++
				z.purgeAll(p.At)
				continue
			}
			count++
			if !z.addPurge(p.Kind, val, p.At) {
				v.warnf("zone %s: invalid %s purge value %q ignored", name, p.Kind, truncate(val, 64))
			}
		}
	}
	for host, list := range z.prefixes {
		slices.SortStableFunc(list, func(a, b prefixRef) int { return b.at.Compare(a.at) })
		z.prefixes[host] = list
	}
}

func (z *zoneCache) purgeAll(at time.Time) {
	if at.After(z.purgedBefore) {
		z.purgedBefore = at
	}
}

// addPurge indexes one purge value; false means the value is invalid.
func (z *zoneCache) addPurge(kind, val string, at time.Time) bool {
	latest := func(m map[string]time.Time, k string) {
		if prev, ok := m[k]; !ok || at.After(prev) {
			m[k] = at
		}
	}
	switch kind {
	case "url":
		host, path, query, _, ok := splitPurgeURL(val)
		if !ok {
			return false
		}
		u := host + path
		if q := normalizeQuery(query, z.query); q != "" {
			u += "?" + q
		}
		latest(z.urls, u)
	case "prefix":
		host, path, query, hasQuery, ok := splitPurgeURL(val)
		if !ok {
			return false
		}
		p := host + path
		if hasQuery {
			p += "?" + query
		}
		z.prefixes[host] = append(z.prefixes[host], prefixRef{value: p, at: at})
	case "tag":
		t := strings.ToLower(strings.TrimSpace(val))
		if t == "" || len(t) > maxTagLen {
			return false
		}
		latest(z.tags, t)
	case "host":
		h := normalizeHost(strings.TrimSpace(val))
		if h == "" {
			return false
		}
		latest(z.hosts, h)
	}
	if at.After(z.lastPurge) {
		z.lastPurge = at
	}
	return true
}

// invalid reports whether e must not be used: malformed, or purged.
func (z *zoneCache) invalid(e *Entry) bool {
	if e.Status < 200 || e.Status > 999 {
		return true
	}
	if e.Stored.Before(z.purgedBefore) {
		return true
	}
	if !z.lastPurge.After(e.Stored) {
		return false // no targeted purge since e was stored
	}
	host, _, _ := strings.Cut(e.URL, "/")
	if at, ok := z.hosts[host]; ok && at.After(e.Stored) {
		return true
	}
	if at, ok := z.urls[e.URL]; ok && at.After(e.Stored) {
		return true
	}
	for _, p := range z.prefixes[host] {
		if !p.at.After(e.Stored) {
			break // newest first: the rest are older than e
		}
		if strings.HasPrefix(e.URL, p.value) {
			return true
		}
	}
	for _, t := range e.Tags {
		if at, ok := z.tags[t]; ok && at.After(e.Stored) {
			return true
		}
	}
	return false
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
