package compile

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
)

// compilePool compiles pool p under ID id: disabled origins are dropped and
// defaults are applied to the strategy, min_healthy, health check and
// outlier detection. An origin CA bundle is copied with its OriginCAID.
func compilePool(id string, p *model.Pool) (edgeconfig.Pool, error) {
	origins := make([]edgeconfig.Origin, 0, len(p.Origins))
	for _, o := range p.Origins {
		if o.Disabled {
			continue
		}
		origins = append(origins, edgeconfig.Origin{
			Key:     id + "/" + o.Name,
			Name:    o.Name,
			Address: o.Address,
			Port:    o.Port,
			Weight:  o.EffectiveWeight(),
		})
	}
	if len(origins) > model.MaxPoolOrigins {
		return edgeconfig.Pool{}, fmt.Errorf("pool %s: %d origins exceed the limit of %d", id, len(origins), model.MaxPoolOrigins)
	}
	hc, err := compileHealthCheck(p.HealthCheck)
	if err != nil {
		return edgeconfig.Pool{}, fmt.Errorf("pool %s: %w", id, err)
	}
	strategy := p.Strategy
	if strategy == "" {
		strategy = model.LBRoundRobin
	}
	// The bundle was parsed when the pool was saved (model.ParseOriginCAPEM)
	// and is parsed again by every edge at load (an edge fails a pool whose
	// bundle does not parse closed, alone); compiling it once per zone that
	// routes to the pool only re-checks its size, which bounds the config.
	if len(p.OriginCAPEM) > model.MaxOriginCABytes {
		return edgeconfig.Pool{}, fmt.Errorf("pool %s: origin CA bundle of %d bytes exceeds the limit of %d", id, len(p.OriginCAPEM), model.MaxOriginCABytes)
	}
	return edgeconfig.Pool{
		ID:          id,
		Name:        p.Name,
		Strategy:    string(strategy),
		MinHealthy:  max(p.MinHealthy, 1),
		Origins:     origins,
		HealthCheck: hc,
		Outlier:     compileOutlier(p.Outlier),
		OriginCAPEM: p.OriginCAPEM,
		OriginCAID:  OriginCAID(p.OriginCAPEM),
	}, nil
}

// OriginCAID identifies an origin CA bundle in compiled configs
// (edgeconfig.Pool.OriginCAID): the hex of the first 8 bytes of
// SHA-256(bundle), or "" without a bundle. The edge recomputes it and
// fails the pool closed (its origins trust no root; the config loads with
// a warning) when it does not match. It identifies the bundle for display
// and that check only: the edge keys its CA pools and transports on the
// bundle's full SHA-256.
func OriginCAID(pemText string) string {
	if pemText == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(pemText))
	return hex.EncodeToString(sum[:8])
}

// compileHealthCheck applies defaults and resolves the expected status
// range (0/0 for tcp). A nil check stays nil (no active probing).
func compileHealthCheck(h *model.HealthCheck) (*edgeconfig.HealthCheck, error) {
	if h == nil {
		return nil, nil
	}
	d := h.WithDefaults()
	var lo, hi int
	if d.Type != "tcp" {
		var err error
		if lo, hi, err = model.ParseExpectStatus(d.ExpectStatus); err != nil {
			return nil, fmt.Errorf("health check: %w", err)
		}
	}
	return &edgeconfig.HealthCheck{
		Type:       d.Type,
		Path:       d.Path,
		Host:       d.Host,
		ExpectLo:   lo,
		ExpectHi:   hi,
		Interval:   edgeconfig.Duration(d.Interval),
		Timeout:    edgeconfig.Duration(d.Timeout),
		Rise:       d.Rise,
		Fall:       d.Fall,
		SkipVerify: d.SkipVerify,
	}, nil
}

// compileOutlier applies the model defaults; nil means all defaults.
func compileOutlier(o *model.OutlierDetection) edgeconfig.Outlier {
	var d model.OutlierDetection
	if o != nil {
		d = *o
	}
	d = d.WithDefaults()
	return edgeconfig.Outlier{
		ConsecutiveFailures: d.ConsecutiveFailures,
		BaseEjection:        edgeconfig.Duration(d.BaseEjection),
		MaxEjectedPercent:   d.MaxEjectedPercent,
	}
}

// sortedPools returns the pools of m sorted by ID (never nil).
func sortedPools(m map[string]edgeconfig.Pool) []edgeconfig.Pool {
	out := make([]edgeconfig.Pool, 0, len(m))
	out = slices.AppendSeq(out, maps.Values(m))
	slices.SortFunc(out, func(a, b edgeconfig.Pool) int { return strings.Compare(a.ID, b.ID) })
	return out
}
