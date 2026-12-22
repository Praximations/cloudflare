package control

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/store"
)

// Zone HSTS (model.HSTSSettings): the warnings of a zone's GET, PATCH and
// POST responses, the operator's ConfigStatus lines and the start-up
// summary. The setting reaches the edges only from a control plane started
// with -zone-hsts (compile.Platform.ZoneHSTS): edges built before the
// field reject every config that carries one (edgeconfig.ZoneSettings.HSTS).

// Kinds of HSTS warning (ZoneWarning.Kind). Only a zone with hsts.enabled
// has any.
const (
	// WarnHSTSNotPublished: the control plane runs without -zone-hsts, so
	// no edge sends the header.
	WarnHSTSNotPublished = "hsts_not_published"
	// WarnHSTSNoRedirect: always_use_https is off, so a visitor who
	// arrives over plain HTTP never receives the header.
	WarnHSTSNoRedirect = "hsts_without_always_use_https"
	// WarnHSTSSubdomains: include_subdomains (with a max_age above 0)
	// while some name of the zone cannot serve HTTPS through the edge.
	WarnHSTSSubdomains = "hsts_subdomains_not_https"
	// WarnHSTSPreload: the preload directive is set (hard to undo).
	WarnHSTSPreload = "hsts_preload"
	// WarnHSTSWithdrawn: a settings PATCH stopped sending a published
	// policy (disabled it) or dropped its include_subdomains, while
	// browsers that received it keep enforcing it for up to its max_age.
	// Only the PATCH response carries it (HSTSChangeWarnings).
	WarnHSTSWithdrawn = "hsts_withdrawn"
)

// ControlOptionZoneHSTS is the platform control flag that publishes the
// zones' hsts settings.
const ControlOptionZoneHSTS = "-zone-hsts"

// maxHSTSNames bounds the names one hsts_subdomains_not_https warning
// lists; it then counts the rest.
const maxHSTSNames = 5

// maxHSTSRejectWarnings bounds the ConfigStatus lines about edges that
// rejected a config carrying HSTS; a last line counts the rest.
const maxHSTSRejectWarnings = 20

// Why a name cannot serve HTTPS through the edge (hsts_subdomains_not_https).
const (
	hstsNotProxied = "not proxied"
	// hstsNotProxiedRouted: an enabled route matches the name, but DNS
	// answers its unproxied record, so browsers never reach the route.
	hstsNotProxiedRouted = "not proxied; a route alone does not send it to the edge"
	hstsDelegated        = "delegated"
	hstsNoCertificate    = "no certificate"
	hstsCertExpired      = "certificate expired"
)

// maxHSTSCNAMEHops bounds how many unproxied CNAMEs of the zone
// hstsUnsafeNames follows to find a proxied name (the limit edge DNS and
// the compiler use).
const maxHSTSCNAMEHops = 8

// HSTSWarnings returns the hsts warnings of zone z for its GET, PATCH and
// POST responses, in this order: hsts_not_published,
// hsts_without_always_use_https, hsts_subdomains_not_https, hsts_preload.
// Only a zone with hsts.enabled has any. The subdomain check reads the
// zone's records, routes and certificates in one store view; if they
// cannot be read, that warning is left out.
func (s *Service) HSTSWarnings(ctx context.Context, z *model.Zone) []ZoneWarning {
	if z == nil || !z.Settings.HSTS.Enabled {
		return nil
	}
	h := z.Settings.HSTS
	var out []ZoneWarning
	if !s.platform.ZoneHSTS {
		out = append(out, ZoneWarning{
			Kind:    WarnHSTSNotPublished,
			Field:   "settings.hsts.enabled",
			Message: "HSTS is stored but the platform does not send it yet; it takes effect when the platform operator enables it",
		})
	}
	if !z.Settings.AlwaysUseHTTPS {
		out = append(out, ZoneWarning{
			Kind:  WarnHSTSNoRedirect,
			Field: "settings.always_use_https",
			Message: "the header is only sent over HTTPS: a visitor who arrives over plain HTTP is not redirected and never " +
				"receives it (the browser preload list also requires the redirect)",
		})
	}
	if h.IncludeSubdomains && h.MaxAge > 0 { // preload implies include_subdomains (Validate)
		if names, more, err := s.hstsUnsafeNames(ctx, z); err == nil && len(names) > 0 {
			list := strings.Join(names, ", ")
			if more > 0 {
				list += fmt.Sprintf(", and %d more", more)
			}
			out = append(out, ZoneWarning{
				Kind:  WarnHSTSSubdomains,
				Field: "settings.hsts.include_subdomains",
				Message: fmt.Sprintf("browsers that receive the header refuse plain HTTP, and certificate errors, for every "+
					"name below the hosts that send it, for max_age; %d names of the zone cannot serve HTTPS through the edge: %s",
					len(names)+more, list),
			})
		}
	}
	if h.Preload {
		out = append(out, ZoneWarning{
			Kind:  WarnHSTSPreload,
			Field: "settings.hsts.preload",
			Message: "the preload directive lets anyone submit this domain to the browsers' HSTS preload list, which " +
				"hard-codes HTTPS for it and every subdomain in browser releases; removal takes months and never " +
				"reaches browsers already shipped",
		})
	}
	return out
}

// HSTSChangeWarnings returns the warnings of a settings PATCH that changed
// zone z's settings from prev, after HSTSWarnings: hsts_withdrawn when it
// stopped sending a policy with a max_age above 0. Browsers keep a policy
// for max_age after the last response that carried it, and only a
// response that carries a new one changes it, so
//   - disabling it leaves every browser that received it enforcing HTTPS
//     (and, with include_subdomains, on every name below) until then; the
//     withdrawal that reaches them is enabled with max_age 0, kept until
//     the old max_age has passed;
//   - dropping include_subdomains (with a max_age above 0) leaves it in
//     place for each host a browser does not visit again.
//
// Only a control plane started with -zone-hsts publishes the policy, so
// only it warns. A max_age that is lowered but stays above 0 is not
// warned about: browsers take it with the next response like any other
// change.
func (s *Service) HSTSChangeWarnings(prev model.ZoneSettings, z *model.Zone) []ZoneWarning {
	if z == nil || !s.platform.ZoneHSTS {
		return nil
	}
	old, cur := prev.HSTS, z.Settings.HSTS
	if !old.Enabled || old.MaxAge <= 0 {
		return nil
	}
	scope := "the zone's hosts"
	if old.IncludeSubdomains {
		scope += " and every name below them"
	}
	switch {
	case !cur.Enabled:
		msg := fmt.Sprintf("browsers that received the header keep enforcing HTTPS on %s for up to %d seconds after "+
			"the last response that carried it, and a disabled policy sends nothing that changes that; to withdraw it, "+
			"keep hsts enabled with max_age 0 until that time has passed, then disable it", scope, old.MaxAge)
		if z.Settings.SSLMode == model.SSLOff {
			msg += "; with ssl_mode off the edge refuses HTTPS for the zone, so until then those browsers cannot reach it at all"
		}
		return []ZoneWarning{{Kind: WarnHSTSWithdrawn, Field: "settings.hsts.enabled", Message: msg}}
	case old.IncludeSubdomains && !cur.IncludeSubdomains && cur.MaxAge > 0:
		return []ZoneWarning{{Kind: WarnHSTSWithdrawn, Field: "settings.hsts.include_subdomains", Message: fmt.Sprintf(
			"browsers keep include_subdomains from each host that sent it until they visit that host again, for up to "+
				"%d seconds: until then they still enforce HTTPS, with no way past certificate errors, on every name "+
				"below it; keep those names serving HTTPS until that time has passed", old.MaxAge)}}
	}
	return nil
}

// hstsUnsafeNames returns the names of zone z that cannot serve HTTPS
// through the edge, each as "name (reason)", sorted by name: at most
// maxHSTSNames, and how many more there are. A name is
//   - delegated: a non-apex NS record's name (other nameservers answer it);
//   - not proxied: it has an A, AAAA or CNAME record, none of them proxied:
//     DNS answers the record (only proxied names answer with the edge's
//     addresses), so browsers go to the record's target, whose HTTPS the
//     platform cannot know. A route does not change that: a name an
//     enabled route matches (exactly, or by a *.parent route) is listed
//     too, with the reason hstsNotProxiedRouted. The one exception is an
//     unproxied CNAME chain of the zone that ends at a proxied name (or at
//     a name only a proxied *.parent record answers) and that a route
//     serves: DNS leads browsers to the edge, so the certificate check
//     below applies to it;
//   - no certificate / certificate expired: the edge serves it (a proxied
//     record, an enabled route's host that is not an unproxied record's
//     name, or the CNAME case above) and no certificate of the zone that
//     is active and before its not_after covers it. The edge still serves
//     an expired certificate (as a last resort), which browsers refuse;
//     with HSTS they offer no way past the error (RFC 6797 section 12.1).
//     Pending and failed certificates cover nothing.
//
// The check is zone-wide (a policy sent from the apex covers every name).
func (s *Service) hstsUnsafeNames(ctx context.Context, z *model.Zone) ([]string, int, error) {
	var (
		recs   []*model.Record
		routes []*model.Route
		certs  []*model.Certificate
	)
	err := s.store.View(ctx, func(tx store.Tx) error {
		var err error
		if recs, err = store.List[*model.Record](tx, model.KindRecord, z.ID); err != nil {
			return err
		}
		if routes, err = store.List[*model.Route](tx, model.KindRoute, z.ID); err != nil {
			return err
		}
		certs, err = store.List[*model.Certificate](tx, model.KindCertificate, z.ID)
		return err
	})
	if err != nil {
		return nil, 0, err
	}
	now := s.now()
	delegated := make(map[string]bool)
	proxied := make(map[string]bool)
	direct := make(map[string]bool)   // unproxied A/AAAA/CNAME
	cnames := make(map[string]string) // unproxied CNAME owner -> target
	owners := make(map[string]bool)   // every record's name
	for _, r := range recs {
		if r == nil {
			continue
		}
		owners[r.Name] = true
		switch {
		case r.Type == model.TypeNS:
			if r.Name != z.Name { // the apex NS is system-managed
				delegated[r.Name] = true
			}
		case r.Type.Proxiable() && r.Proxied:
			proxied[r.Name] = true
		case r.Type.Proxiable():
			direct[r.Name] = true
			if r.Type == model.TypeCNAME {
				cnames[r.Name] = canonName(r.Content)
			}
		}
	}
	routed := make(map[string]bool)
	for _, r := range routes {
		if r != nil && !r.Disabled {
			routed[r.Host] = true
		}
	}
	byRoute := func(name string) bool {
		if routed[name] {
			return true
		}
		_, wild := strings.CutPrefix(name, "*.")
		return !wild && routed["*."+parentName(name)]
	}
	// toEdge reports whether DNS answers the unproxied name n with the
	// edge's addresses: a chain of the zone's unproxied CNAMEs that ends at
	// a proxied name, or at a name without records of its own that a
	// proxied *.parent record answers.
	toEdge := func(n string) bool {
		for range maxHSTSCNAMEHops {
			t, ok := cnames[n]
			if !ok {
				return false
			}
			if proxied[t] {
				return true
			}
			if _, wild := strings.CutPrefix(t, "*."); !owners[t] && !wild && proxied["*."+parentName(t)] {
				return true
			}
			n = t
		}
		return false
	}
	reasons := make(map[string]string)
	for n := range delegated {
		reasons[n] = hstsDelegated
	}
	served := make(map[string]bool, len(proxied)+len(routed))
	for n := range proxied {
		served[n] = true
	}
	for n := range routed {
		if !direct[n] { // an unproxied record's name: decided below
			served[n] = true
		}
	}
	for n := range direct {
		switch {
		case delegated[n] || proxied[n]:
		case byRoute(n) && toEdge(n):
			served[n] = true
		case byRoute(n):
			reasons[n] = hstsNotProxiedRouted
		default:
			reasons[n] = hstsNotProxied
		}
	}
	for n := range served {
		if delegated[n] {
			continue
		}
		if why := certReason(certs, n, now); why != "" {
			reasons[n] = why
		}
	}
	names := make([]string, 0, len(reasons))
	for n := range reasons {
		names = append(names, n)
	}
	slices.Sort(names)
	more := max(len(names)-maxHSTSNames, 0)
	names = names[:len(names)-more]
	for i, n := range names {
		names[i] = n + " (" + reasons[n] + ")"
	}
	return names, more, nil
}

// certReason returns "" when an active certificate of certs that has not
// reached its not_after covers name at now, hstsCertExpired when only an
// expired one (by status or by date) covers it, else hstsNoCertificate.
func certReason(certs []*model.Certificate, name string, now time.Time) string {
	expired := false
	for _, c := range certs {
		if c == nil || !certCovers(c.Hostnames, name) {
			continue
		}
		switch {
		case c.Status == model.CertActive && now.Before(c.NotAfter):
			return ""
		case c.Status == model.CertActive, c.Status == model.CertExpired:
			expired = true
		}
	}
	if expired {
		return hstsCertExpired
	}
	return hstsNoCertificate
}

// certCovers reports whether a certificate for hostnames covers name: an
// equal hostname, or "*.<parent>" for a name one label below <parent> (a
// wildcard name, "*.<parent>", only by that hostname itself).
func certCovers(hostnames []string, name string) bool {
	_, wild := strings.CutPrefix(name, "*.")
	for _, h := range hostnames {
		h = canonName(h)
		if h == name {
			return true
		}
		if !wild && h == "*."+parentName(name) {
			return true
		}
	}
	return false
}

// hstsZones returns how many zones of cfg carry an HSTS policy (0 for nil).
func hstsZones(cfg *edgeconfig.Config) int {
	if cfg == nil {
		return 0
	}
	n := 0
	for i := range cfg.Zones {
		if cfg.Zones[i].Settings.HSTS != nil {
			n++
		}
	}
	return n
}

// hstsStatusWarnings returns the ConfigStatus lines about zone HSTS:
//   - the published config disagrees with -zone-hsts: a flag changed at a
//     restart takes effect with the next write to the store (the restarted
//     publisher keeps serving the saved stable revision until then), and
//     the stable revision edges fall back to still carries HSTS until the
//     fleet runs a revision without it;
//   - a live edge rejected a config that carries HSTS with a digest
//     mismatch: what an edge built before HSTS support reports.
//
// edges is the ConfigStatus's edge list.
func (s *Service) hstsStatusWarnings(ctx context.Context, edges []configsync.EdgeState) []string {
	cur := s.hub.Current()
	if cur == nil {
		return nil
	}
	var out []string
	if !s.platform.ZoneHSTS {
		if n := hstsZones(cur); n > 0 {
			out = append(out, fmt.Sprintf("zone hsts: the published config (rev %d) carries HSTS for %d zones although "+
				"this control plane runs without %s: it was compiled before a restart and is replaced with the next write "+
				"to the store (any change, e.g. PATCH /api/v1/zones/{zone_id}/settings with {}); approve that revision if "+
				"the rollout holds it", cur.Rev, n, ControlOptionZoneHSTS))
		}
		if ro := s.rolloutState(); ro.StableKnown && ro.Stable != 0 && ro.Stable != cur.Rev {
			if st := s.hub.Retained(configsync.Version{Epoch: cur.Epoch, Rev: ro.Stable}); hstsZones(st) > 0 {
				out = append(out, fmt.Sprintf("zone hsts: the stable revision %d carries HSTS for %d zones: edges built "+
					"before HSTS support reject it until every edge applied a later revision without it", ro.Stable, hstsZones(st)))
			}
		}
	} else if hstsZones(cur) == 0 && cur.Epoch == s.store.Epoch() && cur.Rev >= uint64(s.store.Rev()) {
		if n, err := s.hstsEnabledZones(ctx); err == nil && n > 0 {
			out = append(out, fmt.Sprintf("zone hsts: %d zones enable HSTS but the published config (rev %d) carries "+
				"none: it was compiled before this control plane ran with %s; they are published with the next write "+
				"to the store (any change, e.g. PATCH /api/v1/zones/{zone_id}/settings with {})", n, cur.Rev, ControlOptionZoneHSTS))
		}
	}
	return append(out, s.hstsRejectWarnings(cur, edges)...)
}

// hstsRejectWarnings returns one line per live edge whose last rejected
// config failed with a digest mismatch and carries HSTS (or, when that
// config is no longer retained, while the current one does), at most
// maxHSTSRejectWarnings, then a line counting the rest. Such an edge
// reports only "edgeconfig: digest mismatch", and after a downgrade its
// last-known-good copy reads as tampered with: the line names the likely
// cause.
func (s *Service) hstsRejectWarnings(cur *edgeconfig.Config, edges []configsync.EdgeState) []string {
	var out []string
	more := 0
	for _, es := range edges {
		if !es.Live || es.Rejected == nil || !strings.Contains(es.Error, edgeconfig.ErrDigestMismatch.Error()) {
			continue
		}
		cfg := s.hub.Retained(*es.Rejected)
		if cfg == nil {
			cfg = cur
		}
		n := hstsZones(cfg)
		if n == 0 {
			continue
		}
		if len(out) == maxHSTSRejectWarnings {
			more++
			continue
		}
		out = append(out, fmt.Sprintf("zone hsts: edge %s rejected rev %d (digest mismatch): edges built before zone HSTS "+
			"support reject every config that carries it, and this one carries HSTS for %d zones; upgrade the edge, or "+
			"stop publishing HSTS (restart the control plane without %s, write once, approve the revision if it is held, "+
			"and wait until every edge applied it)", es.EdgeID, es.Rejected.Rev, n, ControlOptionZoneHSTS))
	}
	if more > 0 {
		out = append(out, fmt.Sprintf("zone hsts: ... and %d more edges rejected a config that carries HSTS (digest mismatch)", more))
	}
	return out
}

// hstsEnabledZones counts the stored zones with hsts.enabled.
func (s *Service) hstsEnabledZones(ctx context.Context) (int, error) {
	zones, err := s.ListZones(ctx)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, z := range zones {
		if z.Settings.HSTS.Enabled {
			n++
		}
	}
	return n, nil
}

// HSTSSummary counts the stored zones' HSTS settings.
type HSTSSummary struct {
	Enabled           int // zones with hsts.enabled
	IncludeSubdomains int // of those, with include_subdomains
	Preload           int // of those, with preload
	// NotHTTPS counts the enabled zones with a hsts_subdomains_not_https
	// warning now (names that cannot serve HTTPS through the edge).
	NotHTTPS int
}

// ZoneHSTSSummary counts the stored zones' HSTS settings, for the start-up
// summary of a control plane with -zone-hsts.
func (s *Service) ZoneHSTSSummary(ctx context.Context) (HSTSSummary, error) {
	zones, err := s.ListZones(ctx)
	if err != nil {
		return HSTSSummary{}, err
	}
	var sum HSTSSummary
	for _, z := range zones {
		h := z.Settings.HSTS
		if !h.Enabled {
			continue
		}
		sum.Enabled++
		if h.IncludeSubdomains {
			sum.IncludeSubdomains++
		}
		if h.Preload {
			sum.Preload++
		}
		if h.IncludeSubdomains && h.MaxAge > 0 {
			names, _, err := s.hstsUnsafeNames(ctx, z)
			if err != nil {
				return HSTSSummary{}, err
			}
			if len(names) > 0 {
				sum.NotHTTPS++
			}
		}
	}
	return sum, nil
}

// LogZoneHSTS logs, when this control plane publishes the zones' hsts
// settings (-zone-hsts), that it does and how many zones that concerns,
// so that an operator can review them before the first revision rolls
// out: every enabled zone's policy is published at once, and browsers keep
// it for its max_age.
func (s *Service) LogZoneHSTS(ctx context.Context) {
	if !s.platform.ZoneHSTS {
		return
	}
	sum, err := s.ZoneHSTSSummary(ctx)
	if err != nil {
		s.log.Error("zone hsts settings are published to edges (-zone-hsts); counting the zones that enable it failed", "err", err)
		return
	}
	s.log.Info("zone hsts settings are published to edges (-zone-hsts); edges built before HSTS support reject every config that carries one",
		"zones_enabled", sum.Enabled, "include_subdomains", sum.IncludeSubdomains, "preload", sum.Preload,
		"zones_with_names_not_https", sum.NotHTTPS)
}

// warnHSTSPending logs a warning when the config the publisher serves
// after its start disagrees with -zone-hsts (see hstsStatusWarnings): the
// restarted control plane keeps serving the saved stable revision, so a
// changed flag only takes effect with the next write to the store.
func (s *Service) warnHSTSPending(ctx context.Context) {
	for _, w := range s.hstsStatusWarnings(ctx, nil) {
		s.log.Warn(w)
	}
}
