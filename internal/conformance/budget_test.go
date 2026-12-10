package conformance

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net/http"
	"strings"
	"testing"

	"github.com/Praximations/cloudflare/internal/compile"
	"github.com/Praximations/cloudflare/internal/edge/security"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/policy"
)

// TestAdmittedRulesFitTheEdgeBudget is the invariant behind the tenant
// cost limits: whatever the control plane admits evaluates at the edge
// within the default evaluation budget, for any input. Phases filled to
// the limit from a deterministic sample of the language's length-dependent
// operations (regexes, transforms, contains, comparisons, sets and lists,
// over every string field, maps included) are admitted through the control
// plane, published, and evaluated by an edge with default budgets against
// requests whose every field is at, or past, its length bound, filled to
// keep the regexes busy. No evaluation may reach the budget. A control run
// with half the budget shows the requests do charge the rules' static
// cost.
func TestAdmittedRulesFitTheEdgeBudget(t *testing.T) {
	ctx := context.Background()
	c := newCP(t)
	for _, l := range []*model.List{
		{Name: "words", Kind: model.ListKindString, Items: []string{"union select", "aab"}},
		{Name: "nets", Kind: model.ListKindIP, Items: []string{"192.0.2.0/24"}},
	} {
		if _, err := c.svc.CreateList(ctx, l, false); err != nil {
			t.Fatal(err)
		}
	}
	lists := map[string]string{"words": policy.ListString, "nets": policy.ListIP}

	fields := []string{
		"http.host", "http.method", "http.path", "http.path.raw", "http.query", "http.uri",
		"http.user_agent", "http.referer", "http.cookie", "http.request.body", "http.request.content_type",
		`http.request.headers["x-a"]`, `http.request.args["q"]`, `http.request.cookies["sid"]`,
	}
	regexes := []string{
		`(?i)union\\s+select`, `(.*a){8}x`, `a.*b.*c`, `[a-z]+=[0-9]{4}`, `(?i)<script`,
		`^/wp-(admin|login)`, `(a|aa)+$`, `(?i)(sqlmap|nikto|nmap|masscan)`, `\\.\\./`,
	}
	atom := func(r *rand.Rand) string {
		f := fields[r.IntN(len(fields))]
		re := regexes[r.IntN(len(regexes))]
		switch r.IntN(10) {
		case 0, 1, 2:
			return fmt.Sprintf(`%s matches "%s"`, f, re)
		case 3:
			return fmt.Sprintf(`url_decode(lower(%s)) matches "%s"`, f, re)
		case 4:
			return fmt.Sprintf(`upper(%s) contains "UNION SELECT"`, f)
		case 5:
			return fmt.Sprintf(`%s contains "aab" and not %s starts_with "aaaa"`, f, f)
		case 6:
			return fmt.Sprintf(`%s ends_with "aab" or %s == "aaa"`, f, f)
		case 7:
			return fmt.Sprintf(`lower(%s) in $words or %s in {"a" "b" "c"}`, f, f)
		case 8:
			return fmt.Sprintf(`len(%s) > 100 and ip.src in $nets`, f)
		default:
			return fmt.Sprintf(`known(%s) and %s != ""`, f, f)
		}
	}
	gen := func(r *rand.Rand) string {
		expr := atom(r)
		for r.IntN(3) == 0 {
			op := " or "
			if r.IntN(2) == 0 {
				op = " and "
			}
			expr = "(" + expr + ")" + op + "(" + atom(r) + ")"
		}
		if r.IntN(5) == 0 {
			expr = "not (" + expr + ")"
		}
		return expr
	}
	// fill returns log rules (every rule runs) for phase whose cost, with
	// what the phase reserves for the zone settings' implicit rule, is
	// as close to the limit as the sample allows.
	fill := func(r *rand.Rand, prefix, phase string) ([]model.Rule, int) {
		reserved, err := compile.ReservedPhaseCost(phase)
		if err != nil {
			t.Fatal(err)
		}
		var rules []model.Rule
		total := reserved
		for try := 0; try < 2000 && len(rules) < model.MaxRulesPerPhase && total < policy.MaxPhaseCost; try++ {
			expr := gen(r)
			p, err := policy.Compile(expr, policy.Options{Lists: lists})
			if err != nil {
				t.Fatalf("%s: %v", expr, err)
			}
			if total+p.Cost() > policy.MaxPhaseCost {
				continue
			}
			total += p.Cost()
			rules = append(rules, model.Rule{ID: fmt.Sprintf("%s%d", prefix, len(rules)), Expression: expr, Action: "log"})
		}
		if total < policy.MaxPhaseCost*99/100 {
			t.Fatalf("phase %s filled to %d of %d only", phase, total, policy.MaxPhaseCost)
		}
		return rules, total - reserved
	}

	type filled struct {
		zone  string
		costs map[string]int
	}
	var zones []filled
	for seed := range uint64(3) {
		r := rand.New(rand.NewPCG(seed, 0x5eed))
		st := model.DefaultZoneSettings()
		st.Security.Bot.Mode = model.BotLog // the implicit bot rule runs in the firewall phase
		name := fmt.Sprintf("budget-%d.example", seed)
		z := c.zone(t, name, &st)
		f := filled{zone: name, costs: map[string]int{}}
		for _, phase := range []string{policy.PhaseFirewall, policy.PhaseFirewallManaged} {
			rules, cost := fill(r, phase+"-", phase)
			res, err := c.svc.PutRuleset(ctx, z.ID, phase, rules, 0, false)
			if err != nil {
				t.Fatalf("%s %s: the control plane refused rules within the limit: %v", name, phase, err)
			}
			for _, w := range res.Warnings {
				if w.Kind == compile.FindingOverBudget {
					t.Errorf("%s: %+v", name, w)
				}
			}
			t.Logf("%s %s: %d rules, phase cost %d (own rules %d) of %d", name, phase, len(rules), res.PhaseCost, cost, policy.MaxPhaseCost)
			f.costs[phase] = res.PhaseCost
		}
		zones = append(zones, f)
	}
	cfg := c.published(t)

	// Requests with every field at its bound (and past it, for the
	// truncation), in three fills: a regex-busy one, attack words, and
	// percent escapes for url_decode. The attack words hold the sample's
	// regex literals, in every field (no '&' in the URI, so that the
	// query argument is as long as the query), so that the prefilters
	// pass and the regexes run: without them the prefilter scan rules a
	// regex out, and the request charges the scan only.
	// fit repeats unit whole (escapes stay valid) and pads to n bytes.
	fit := func(unit string, n int) string {
		s := strings.Repeat(unit, n/len(unit))
		return s + strings.Repeat("a", n-len(s))
	}
	type variant struct{ uri, text string }
	variants := []variant{
		{"a", "a"},
		{"aab=1234+select+sqlmap/wp-admin/../<script+", "union select <script ../ aab=1234 sqlmap /wp-admin "},
		{"%61", "%61%2e%2E/"},
	}
	requests := func(scale int) []*http.Request {
		var out []*http.Request
		for _, v := range variants {
			const uri, header, body = 8 << 10, 8 << 10, security.DefaultMaxBodyInspect
			target := "/" + fit(v.uri, scale*uri/2-1) + "?q=" + fit(v.uri, scale*uri/2-3)
			r := newRequest(http.MethodPost, "", target, fit(v.text, scale*body), map[string]string{
				"User-Agent":   fit(v.text, scale*header),
				"Referer":      fit(v.text, scale*header),
				"X-A":          fit(v.text, scale*header),
				"Content-Type": fit(v.text, scale*header),
				"Cookie":       "sid=" + fit(v.uri, scale*header-4),
			})
			out = append(out, r)
		}
		return out
	}

	run := func(opts security.Options, scale int, z filled) security.Stats {
		t.Helper()
		opts.Logger, opts.Now = quietLogger(), c.clock.Now
		rt := security.NewRuntime(opts)
		v, err := rt.Build(cfg)
		if err != nil {
			t.Fatal(err)
		}
		// At the default budget nothing is reported; below it, every
		// phase is reported over the budget (by design).
		if w := v.Warnings(); len(w) != 0 && opts.PhaseBudget == 0 {
			t.Fatalf("edge warnings: %q", w)
		}
		h := v.Security(&origin{})
		cz := zoneOf(t, cfg, z.zone)
		for _, r := range requests(scale) {
			r.Host = z.zone
			if rec := serve(h, cfg, cz, r); rec.Code != http.StatusOK {
				t.Errorf("%s: status %d; want 200 (every rule logs)", z.zone, rec.Code)
			}
		}
		return rt.Stats()
	}
	// The zone CPU share is another limit (tested on its own); it is
	// disabled so that only the budgets are under test.
	for _, z := range zones {
		for _, scale := range []int{1, 2} {
			st := run(security.Options{ZoneCPUShare: -1}, scale, z)
			if st.BudgetExceeded != 0 || st.LimitFailClosed != 0 || st.PhaseFailures != 0 || st.ZoneThrottled != 0 {
				t.Errorf("%s, fields at %dx their bound: stats %+v; want no limit reached", z.zone, scale, st)
			}
		}
	}
	// Control: the requests charge close to the static cost, so half the
	// budget does not pay for them. They do with every field at its bound
	// (at 1x, the path and the query are half the URI's bound each).
	if st := run(security.Options{ZoneCPUShare: -1, PhaseBudget: policy.MaxPhaseCost / 2}, 2, zones[0]); st.BudgetExceeded == 0 {
		t.Errorf("half the budget: stats %+v; want the budget reached (the requests do not exercise the rules' cost)", st)
	}
}
