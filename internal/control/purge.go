package control

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/store"
)

// Cache purges travel through the normal snapshot pipeline: a purge is
// stored in the zone's PurgeState and takes effect on an edge when that
// edge applies a config compiled after it (rollout latency). A dedicated
// fast purge channel is future work.
//
// Clock skew: an edge invalidates an entry when the entry's store time, by
// the edge's clock, is before the purge time, by the control plane's
// clock. Purges are therefore stamped At = request time + MaxClockSkew
// (default 2s). An edge whose clock runs at most MaxClockSkew ahead of the
// control plane's invalidates every matching entry stored before the purge
// was requested; one running d > MaxClockSkew ahead may keep entries it
// stored up to d - MaxClockSkew before the request. Entries stored up to
// MaxClockSkew after the request may be invalidated too (over-purging: an
// extra origin fetch, never a stale answer).
//
// Size: retention bounds each zone's purges (model.PurgeState.Pruned) and
// the platform-wide budget bounds all zones' purges together
// (model.PrunePurgeStates): a purge that exceeds it folds the oldest
// purges platform-wide into their zones' watermarks. The publisher also
// refuses any config larger than MaxConfigBytes (publisher.go).

// Defaults of the feature limits.
const (
	defaultMaxClockSkew = 2 * time.Second
	maxMaxClockSkew     = time.Hour
)

// featureLimits are the Service's purge and publish limits.
type featureLimits struct {
	maxClockSkew   time.Duration
	maxConfigBytes int64
	purgeBudget    model.PurgeBudget // replaceable in tests
}

func newFeatureLimits(o Options) (featureLimits, error) {
	l := featureLimits{maxClockSkew: o.MaxClockSkew, maxConfigBytes: o.MaxConfigBytes, purgeBudget: model.DefaultPurgeBudget()}
	switch {
	case l.maxClockSkew == 0:
		l.maxClockSkew = defaultMaxClockSkew
	case l.maxClockSkew < 0 || l.maxClockSkew > maxMaxClockSkew:
		return l, fmt.Errorf("control: MaxClockSkew must be between 0 and %s, not %s", maxMaxClockSkew, o.MaxClockSkew)
	}
	switch {
	case l.maxConfigBytes == 0:
		l.maxConfigBytes = edgeconfig.MaxEncodedSize / 2
	case l.maxConfigBytes < 0 || l.maxConfigBytes > edgeconfig.MaxEncodedSize:
		return l, fmt.Errorf("control: MaxConfigBytes must be between 1 and %d (edgeconfig.MaxEncodedSize), not %d", edgeconfig.MaxEncodedSize, o.MaxConfigBytes)
	}
	return l, nil
}

// PurgeRequest selects what POST /zones/{id}/purge_cache invalidates.
// Exactly one selector must be given: PurgeEverything, or one non-nil
// value list with 1..model.MaxPurgeValues values.
type PurgeRequest struct {
	PurgeEverything bool     `json:"purge_everything,omitempty"`
	URLs            []string `json:"urls,omitempty"`     // "https://host/path?query"; scheme optional
	Prefixes        []string `json:"prefixes,omitempty"` // "host/path/" prefixes; scheme optional
	Tags            []string `json:"tags,omitempty"`     // Cache-Tag values (case-insensitive)
	Hosts           []string `json:"hosts,omitempty"`    // host names of the zone
}

// PurgeKindEverything is PurgeResult.Kind for a purge-everything request.
const PurgeKindEverything = "everything"

// PurgeResult describes a stored purge.
type PurgeResult struct {
	ZoneID string `json:"zone_id"`
	// Kind is "everything", "url", "prefix", "tag" or "host".
	Kind string `json:"kind"`
	// Values are the normalised values ("host/path[?query]" for urls and
	// prefixes, lowercase tags and hosts), sorted and de-duplicated.
	Values []string `json:"values,omitempty"`
	// At is the purge time: the request time plus MaxClockSkew.
	At time.Time `json:"at"`
	// PurgedBefore is the zone's purge-everything watermark after this
	// purge (and after retention folded older purges into it).
	PurgedBefore time.Time `json:"purged_before"`
	// Retained is the number of targeted purges the zone keeps.
	Retained int `json:"retained_purges"`
}

// PurgeCache records a cache purge for zone zoneID at the current time
// plus MaxClockSkew and applies retention (model.PurgeState.Pruned) and the
// platform-wide purge budget (model.PrunePurgeStates; other zones whose
// oldest purges fold are written too). URL and prefix hosts, and purged
// hosts, must lie in the zone.
func (s *Service) PurgeCache(ctx context.Context, zoneID string, req PurgeRequest) (*PurgeResult, model.Rev, error) {
	now := s.now()
	at := now.Add(s.limits.maxClockSkew)
	var res *PurgeResult
	rev, err := s.store.Update(ctx, func(tx store.Tx) error {
		z, err := getZone(tx, zoneID)
		if err != nil {
			return err
		}
		kind, values, err := purgeSelector(z, req)
		if err != nil {
			return err
		}
		ps, err := store.Get[*model.PurgeState](tx, model.KindPurgeState, z.ID)
		exists := err == nil
		switch {
		case errors.Is(err, store.ErrNotFound):
			ps = &model.PurgeState{Meta: model.Meta{ID: z.ID}, ZoneID: z.ID}
		case err != nil:
			return err
		}
		if kind == PurgeKindEverything {
			if at.After(ps.PurgedBefore) {
				ps.PurgedBefore = at
			}
		} else {
			ps.Purges = append(ps.Purges, model.Purge{Kind: kind, Values: values, At: at})
		}
		next, others, err := s.prunePurges(tx, ps, now)
		if err != nil {
			return err
		}
		if err := next.Validate(); err != nil {
			return err
		}
		if exists {
			err = store.Update(tx, model.KindPurgeState, next)
		} else {
			err = store.Create(tx, model.KindPurgeState, next)
		}
		if err != nil {
			return err
		}
		// Zones whose oldest purges the budget folded.
		for _, o := range others {
			if err := store.Update(tx, model.KindPurgeState, o); err != nil {
				return err
			}
			oz, err := getZone(tx, o.ZoneID)
			if errors.Is(err, store.ErrNotFound) {
				continue // orphaned state: not compiled
			}
			if err != nil {
				return err
			}
			if err := touchZone(tx, oz); err != nil {
				return err
			}
		}
		res = &PurgeResult{ZoneID: z.ID, Kind: kind, Values: values, At: at, PurgedBefore: next.PurgedBefore, Retained: len(next.Purges)}
		return touchZone(tx, z)
	})
	if err != nil {
		return nil, 0, err
	}
	s.log.Info("cache purge recorded", "zone_id", zoneID, "kind", res.Kind, "values", len(res.Values))
	return res, rev, nil
}

// prunePurges applies retention to ps (the zone's updated state) and the
// platform-wide budget to it and every other zone's stored state. It
// returns ps pruned and the other states the budget changed.
func (s *Service) prunePurges(tx store.Tx, ps *model.PurgeState, now time.Time) (*model.PurgeState, []*model.PurgeState, error) {
	all, err := store.List[*model.PurgeState](tx, model.KindPurgeState, "")
	if err != nil {
		return nil, nil, err
	}
	states := []*model.PurgeState{ps}
	for _, o := range all {
		if o.ID != ps.ID {
			states = append(states, o)
		}
	}
	pruned, changed := model.PrunePurgeStates(states, now, s.limits.purgeBudget)
	var others []*model.PurgeState
	for i := 1; i < len(pruned); i++ {
		if changed[i] {
			others = append(others, withPurges(pruned[i]))
		}
	}
	return withPurges(pruned[0]), others, nil
}

// withPurges stores an empty purge list as [] rather than null.
func withPurges(ps *model.PurgeState) *model.PurgeState {
	if ps.Purges == nil {
		ps.Purges = []model.Purge{}
	}
	return ps
}

// purgeSelector checks that req has exactly one selector and returns its
// kind and normalised values.
func purgeSelector(z *model.Zone, req PurgeRequest) (string, []string, error) {
	type selector struct {
		field, kind string
		values      []string
	}
	var given []selector
	if req.PurgeEverything {
		given = append(given, selector{field: "purge_everything", kind: PurgeKindEverything})
	}
	for _, sel := range []selector{
		{"urls", model.PurgeURL, req.URLs},
		{"prefixes", model.PurgePrefix, req.Prefixes},
		{"tags", model.PurgeTag, req.Tags},
		{"hosts", model.PurgeHost, req.Hosts},
	} {
		if sel.values != nil {
			given = append(given, sel)
		}
	}
	switch len(given) {
	case 0:
		return "", nil, model.Invalid("", "name what to purge: exactly one of purge_everything (true), urls, prefixes, tags or hosts")
	case 1:
	default:
		names := make([]string, len(given))
		for i, g := range given {
			names[i] = g.field
		}
		return "", nil, model.Invalid("", "exactly one of purge_everything, urls, prefixes, tags or hosts may be given, not %s", strings.Join(names, " and "))
	}
	sel := given[0]
	if sel.kind == PurgeKindEverything {
		return sel.kind, nil, nil
	}
	if n := len(sel.values); n < 1 || n > model.MaxPurgeValues {
		return "", nil, model.Invalid(sel.field, "must hold between 1 and %d values, has %d", model.MaxPurgeValues, n)
	}
	ve := &model.ValidationError{}
	out := make([]string, 0, len(sel.values))
	for i, v := range sel.values {
		var norm string
		var err error
		switch sel.kind {
		case model.PurgeURL, model.PurgePrefix:
			norm, err = normalizePurgeURL(z, v)
		case model.PurgeTag:
			norm, err = normalizePurgeTag(v)
		case model.PurgeHost:
			norm, err = normalizePurgeHost(z, v)
		}
		if err != nil {
			ve.Add(fmt.Sprintf("%s[%d]", sel.field, i), "%s", err.Error())
			continue
		}
		out = append(out, norm)
	}
	if err := ve.Err(); err != nil {
		return "", nil, err
	}
	slices.Sort(out)
	return sel.kind, slices.Compact(out), nil
}

// normalizePurgeURL turns a URL or prefix into the form the edge matches,
// "host/path[?query]": the http(s) scheme is stripped, the host is
// lowercased without port or trailing dot and must lie in zone z, the
// fragment is dropped, the path takes its escaped form (url.URL.EscapedPath,
// the form of the edge's cache keys; an empty path is "/") and the query is
// kept as given.
//
// A leading "scheme://" is a scheme only when "://" comes before the first
// '/' or '?', so a URL carrying another URL in its path or query
// ("host/redirect?to=https://other/x") keeps it. The edge's purge parser
// (internal/edge/cache splitPurgeURL) reads values the same way; a
// conformance test (internal/conformance) checks that every normalised
// value parses back to the same host, path and query there.
func normalizePurgeURL(z *model.Zone, raw string) (string, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return "", errors.New("empty value")
	}
	if len(v) > model.MaxPurgeURLLen {
		return "", fmt.Errorf("longer than %d bytes", model.MaxPurgeURLLen)
	}
	if strings.IndexFunc(v, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
		return "", errors.New("must not contain spaces or control characters")
	}
	if i := strings.Index(v, "://"); i >= 0 {
		if j := strings.IndexAny(v, "/?"); j < 0 || i < j {
			scheme := v[:i]
			if !strings.EqualFold(scheme, "http") && !strings.EqualFold(scheme, "https") {
				return "", fmt.Errorf("scheme %q is not http or https", clipText(scheme, 16))
			}
			v = v[i+len("://"):]
		}
	}
	v, _, _ = strings.Cut(v, "#")
	cut := strings.IndexAny(v, "/?")
	hostPart, rest := v, ""
	if cut >= 0 {
		hostPart, rest = v[:cut], v[cut:]
	}
	host, err := purgeHost(z, hostPart, true)
	if err != nil {
		return "", err
	}
	if rest == "" || rest[0] == '?' {
		rest = "/" + rest
	}
	u, err := url.Parse("http://" + host + rest)
	if err != nil || u.Host != host || u.User != nil || u.Fragment != "" {
		return "", errors.New("not a valid URL")
	}
	out := host + u.EscapedPath()
	if u.RawQuery != "" || u.ForceQuery {
		out += "?" + u.RawQuery
	}
	if len(out) > model.MaxPurgeURLLen {
		return "", fmt.Errorf("longer than %d bytes once escaped", model.MaxPurgeURLLen)
	}
	return out, nil
}

// normalizePurgeHost returns a host name of zone z, lowercased without a
// trailing dot.
func normalizePurgeHost(z *model.Zone, raw string) (string, error) {
	return purgeHost(z, strings.TrimSpace(raw), false)
}

// purgeHost canonicalises h (dropping a port when allowPort) and checks
// that it is a host name in zone z.
func purgeHost(z *model.Zone, h string, allowPort bool) (string, error) {
	if allowPort {
		if i := strings.LastIndexByte(h, ':'); i >= 0 && isDigits(h[i+1:]) {
			h = h[:i]
		}
	}
	if h == "" {
		return "", errors.New("missing host")
	}
	n, err := model.NormalizeName(h, model.NameOptions{})
	if err != nil {
		return "", fmt.Errorf("host %q: %v", clipText(h, 80), err)
	}
	if !model.InZone(n, z.Name) {
		return "", fmt.Errorf("host %s is not in zone %s", n, z.Name)
	}
	return n, nil
}

// normalizePurgeTag trims and lowercases a cache tag (the edge compares
// tags case-insensitively).
func normalizePurgeTag(raw string) (string, error) {
	t := strings.ToLower(strings.TrimSpace(raw))
	switch {
	case t == "":
		return "", errors.New("empty tag")
	case len(t) > model.MaxPurgeTagLen:
		return "", fmt.Errorf("longer than %d bytes", model.MaxPurgeTagLen)
	case strings.ContainsRune(t, ','):
		return "", errors.New("must not contain ',' (Cache-Tag separates tags with commas)")
	case strings.IndexFunc(t, unicode.IsControl) >= 0:
		return "", errors.New("must not contain control characters")
	}
	return t, nil
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// clipText shortens s for an error message.
func clipText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return truncate(s, n) + "..."
}

// checkConfigSize refuses a config whose JSON encoding (what edges decode,
// at most edgeconfig.MaxEncodedSize bytes) exceeds MaxConfigBytes: an
// edge that cannot decode a snapshot cannot apply any later change either.
func (s *Service) checkConfigSize(cfg *edgeconfig.Config) error {
	var n countingWriter
	if err := edgeconfig.Encode(&n, cfg); err != nil {
		return fmt.Errorf("control: config revision %d cannot be encoded: %w", cfg.Rev, err)
	}
	if n > countingWriter(s.limits.maxConfigBytes) {
		return fmt.Errorf("control: config revision %d is %d bytes encoded, over the publish limit of %d (edges decode at most %d); not published, edges keep their current config",
			cfg.Rev, n, s.limits.maxConfigBytes, edgeconfig.MaxEncodedSize)
	}
	return nil
}

// countingWriter counts the bytes written to it.
type countingWriter int64

func (w *countingWriter) Write(p []byte) (int, error) {
	*w += countingWriter(len(p))
	return len(p), nil
}
