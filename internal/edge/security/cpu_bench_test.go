package security

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/compile/managed"
	"github.com/Praximations/cloudflare/internal/edge/reqctx"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// Policy CPU per request, as the zone CPU limiter (Options.ZoneCPUShare)
// accounts it, for the defaults' rationale (DefaultZoneCPUShare,
// Options.ManagedBudget). BenchmarkPolicyCPU runs the managed WAF
// (platform-core, log mode so that every rule runs) and a budget-sized
// zone rule over benign and adversarial requests, and reports the time the
// runtime charged to the zone per request ("policy-ns/op"; the figures
// before and after the regex prefilters are next to
// internal/policy.MaxRuleCost). Run it with
//
//	go test -run '^$' -bench PolicyCPU -benchtime 20x ./internal/edge/security/

// cpuCase is one request shape.
type cpuCase struct {
	name, method, target, body string
	cookie                     string // the Cookie header ("" none)
}

func cpuCases() []cpuCase {
	q := strings.Repeat("a=1&", 2047) // an 8 KiB query
	return []cpuCase{
		{"get-short", "GET", "/index.html?page=2", "", ""},
		{"post-json-2k", "POST", "/api/v1/items", `{"items":[` + strings.Repeat(`{"id":12345,"name":"widget","tags":["a","b"]},`, 44) + `{}]}`, ""},
		{"get-query-8k", "GET", "/search?" + q[:len(q)-1], "", ""},
		// Adversarial bodies at the inspection limit: each keeps many
		// threads of some managed regex alive at every byte.
		{"post-quotes-16k", "POST", "/form", strings.Repeat("' or ", DefaultMaxBodyInspect/5), ""},
		{"post-comments-16k", "POST", "/form", strings.Repeat("union/*", DefaultMaxBodyInspect/7), ""},
		{"post-shell-16k", "POST", "/form", strings.Repeat(";/usr/", DefaultMaxBodyInspect/6), ""},
		{"post-tags-16k", "POST", "/form", strings.Repeat("<a b ", DefaultMaxBodyInspect/5), ""},
	}
}

// cpuConfig is a zone whose firewall_managed phase executes the managed
// WAF at paranoia (0: no WAF) and whose firewall phase runs expr (""
// none).
func cpuConfig(tb testing.TB, paranoia int, expr string) *edgeconfig.Config {
	tb.Helper()
	var phases []edgeconfig.Phase
	if expr != "" {
		phases = append(phases, phase("firewall", rule("zone", expr, "log")))
	}
	if paranoia > 0 {
		phases = append(phases, phase("firewall_managed", withParams(rule("waf", "true", "execute"),
			edgeconfig.ActionParams{Execute: &edgeconfig.Execute{Ruleset: managed.CoreID, Mode: "log", Paranoia: paranoia}})))
	}
	cfg := config(pol(phases...))
	sets, err := managed.Rulesets()
	if err != nil {
		tb.Fatal(err)
	}
	cfg.ManagedRulesets = sets
	return cfg
}

func BenchmarkPolicyCPU(b *testing.B) {
	for _, set := range []struct {
		name     string
		paranoia int
		expr     string
	}{
		{"waf-p1", 1, ""},
		{"waf-p4", 4, ""},
		// The heaviest regex of this family the API admits and
		// DefaultPhaseBudget pays for over an 8 KiB URI (680,023 units;
		// {30} costs 1,253,533 and is refused); it runs over the whole
		// input with every NFA thread live.
		{"budget-sized", 0, `http.uri matches "(.*a){16}x"`},
		// The priciest classes per unit (internal/policy
		// BenchmarkCostModel): case-folded literals with every thread
		// live (746,933 units, of which 1,366 for the prefilter scan,
		// which finds the literal in "aaa..." so that the regex runs), and
		// a Unicode class, which weighs three units per instruction for
		// its binary search (737,374 units).
		{"budget-sized-fold", 0, `http.uri matches "(?i)a{88}x"`},
		{"budget-sized-unicode", 0, `http.uri matches "\\pL{29}x"`},
		// Field references through the edge's own Env (the policy
		// package's BenchmarkCostModel uses a static one): 85 reads of an
		// 8 KiB http.uri with a query, 256 units. Each read must not copy
		// the value (TestFieldReferencesDoNotCopy).
		{"field-refs", 0, strings.Repeat("known(http.uri) and ", 84) + "known(http.uri)"},
		// Map fields (11 units each) over 4,095 repeated query
		// arguments and 2,047 repeated cookies: the first reference
		// parses and joins them once, in linear time
		// (TestRepeatedPairsAreJoinedOnce).
		{"map-fields", 0, `http.request.args["a"] == "x" or http.request.cookies["a"] == "x"`},
	} {
		rt := NewRuntime(Options{Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), ZoneCPUShare: -1, Now: time.Now})
		v, err := rt.Build(cpuConfig(b, set.paranoia, set.expr))
		if err != nil {
			b.Fatal(err)
		}
		h := v.Security(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		cases := cpuCases()
		switch {
		case set.name == "field-refs":
			cases = []cpuCase{{"get-uri-query-8k", "GET", "/" + strings.Repeat("p", 4095) + "?" + strings.Repeat("q", 4095), "", ""}}
		case set.name == "map-fields":
			q := strings.TrimSuffix(strings.Repeat("a&", 4095), "&")
			cases = []cpuCase{{"get-repeated-pairs-8k", "GET", "/?" + q, "", strings.Repeat("a=; ", 2047)}}
		case set.expr != "":
			cases = []cpuCase{{"get-uri-8k", "GET", "/" + strings.Repeat("a", 8191), "", ""}}
		}
		for _, c := range cases {
			b.Run(set.name+"/"+c.name, func(b *testing.B) {
				before, _ := rt.ZoneCPU(testZoneID)
				for b.Loop() {
					r := req(c.method, c.target, c.body)
					if c.cookie != "" {
						r.Header.Set("Cookie", c.cookie)
					}
					rec := httptest.NewRecorder()
					h.ServeHTTP(rec, r.WithContext(reqctx.With(r.Context(), testInfo(r))))
				}
				after, _ := rt.ZoneCPU(testZoneID)
				b.ReportMetric(float64(after.Used-before.Used)/float64(b.N), "policy-ns/op")
				if s := rt.Stats(); s.BudgetExceeded != 0 || s.PhaseFailures != 0 {
					b.Fatalf("stats %+v", s)
				}
			})
		}
	}
}
