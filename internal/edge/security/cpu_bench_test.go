package security

import (
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/compile/managed"
	"github.com/Praximations/cloudflare/internal/edge/reqctx"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/policy"
)

// Policy CPU per request, as the zone CPU limiter (Options.ZoneCPUShare)
// accounts it, for the defaults' rationale (DefaultZoneCPUShare,
// Options.ManagedBudget). BenchmarkPolicyCPU runs the managed WAF
// (platform-core, log mode so that every rule runs) and a budget-sized
// zone rule over benign and adversarial requests, and reports the time the
// runtime charged to the zone per request ("policy-ns/op"; the figures
// before and after the regex prefilters are next to
// internal/policy.MaxRuleCost). The benign requests come in two kinds:
// literal-free ones, on which every prefiltered regex costs only its scan
// (and url_decode has nothing to decode), the best case of the
// prefilters; and requests with English text (cpuTextCases), whose
// ordinary words hold literals of some managed regexes, which then run.
// Quote the latter for ordinary traffic. Run it with
//
//	go test -run '^$' -bench PolicyCPU -benchtime 20x ./internal/edge/security/

// cpuCase is one request shape.
type cpuCase struct {
	name, method, target, body string
	cookie                     string // the Cookie header ("" none)
}

func cpuCases() []cpuCase {
	q := strings.Repeat("a=1&", 2047) // an 8 KiB query
	cases := []cpuCase{
		{"get-short", "GET", "/index.html?page=2", "", ""},
		// Benign requests that hold none of the managed regexes'
		// literals: each prefiltered regex costs only its scan.
		{"post-json-2k", "POST", "/api/v1/items", `{"items":[` + strings.Repeat(`{"id":12345,"name":"widget","tags":["a","b"]},`, 44) + `{}]}`, ""},
		{"get-query-8k", "GET", "/search?" + q[:len(q)-1], "", ""},
	}
	cases = append(cases, cpuTextCases()...)
	return append(cases,
		// Adversarial bodies at the inspection limit: each keeps many
		// threads of some managed regex alive at every byte.
		cpuCase{"post-quotes-16k", "POST", "/form", strings.Repeat("' or ", DefaultMaxBodyInspect/5), ""},
		cpuCase{"post-comments-16k", "POST", "/form", strings.Repeat("union/*", DefaultMaxBodyInspect/7), ""},
		cpuCase{"post-shell-16k", "POST", "/form", strings.Repeat(";/usr/", DefaultMaxBodyInspect/6), ""},
		cpuCase{"post-tags-16k", "POST", "/form", strings.Repeat("<a b ", DefaultMaxBodyInspect/5), ""},
	)
}

// cpuTextCases are benign requests with English text, closer to real
// traffic than the literal-free ones: ordinary words hold literals of
// some managed regexes, which then run (TestPolicyCPUCases).
func cpuTextCases() []cpuCase {
	return []cpuCase{
		textJSON("post-json-2k-reviews", cpuReviews),
		textJSON("post-json-2k-notes", []string{cpuNotes}),
		textQuery("get-query-8k-words", false),
		textQuery("get-query-8k-comments", true),
	}
}

// cpuReviews and cpuNotes are English prose as JSON bodies carry it.
// Both hold apostrophes (the literal of sqli-body-tautology) and the
// words "and", "or" and "on" (in a query, the literals of sqli-tautology
// and xss-attribute-injection); the notes also hold "selection" (whose
// "select" is a literal of sqli-body).
var (
	cpuReviews = []string{
		"Great little kettle. It boils fast and the handle stays cool, but the lid doesn't always close on the first try. I'd buy it again for the price.",
		"Arrived two days late and the box was damaged, although the kettle itself was fine. Customer service replied quickly and offered a refund on shipping.",
		"We use it every morning for tea and coffee. It's quiet, easy to clean and looks nice on the counter. The cord could be a little longer.",
		"Stopped working after three months. The light still comes on but the water never heats up. Sent it back under the warranty, or so I hope.",
		"Does what it says. Not the fastest one we've owned, but the auto shut-off works well and the filter keeps the scale out of our cups.",
		"Bought this as a gift for my parents and they love it. They said it's much lighter than their old one and the handle is easier to hold.",
	}
	cpuNotes = "We discussed the order of operations and the information on the new selection process. Don't forget to update the description, or contact the team."
	// cpuWords are search terms: no apostrophe, but "and", "or" and "on".
	cpuWords = strings.Fields("the best hotels and apartments in london for families or couples with free breakfast near the station " +
		"information about prices reviews and photos of rooms order by rating")
)

// textJSON is a POST of a JSON array of texts (cycled) of about 2 KiB.
func textJSON(name string, texts []string) cpuCase {
	body := `{"items":[`
	for i := 0; ; i++ {
		item := fmt.Sprintf(`{"id":%d,"author":"user%d","rating":%d,"text":%q},`, 1000+i, 17*i%97, 1+i%5, texts[i%len(texts)])
		if len(body)+len(item) > 2044 {
			return cpuCase{name, "POST", "/api/v1/items", body + `{}]}`, ""}
		}
		body += item
	}
}

// textQuery is a GET with an 8 KiB query of English: search terms
// (cpuWords) or, with comments, the review sentences form-encoded.
func textQuery(name string, comments bool) cpuCase {
	q := ""
	for i := 0; ; i++ {
		f := fmt.Sprintf("c%d=%s", i, url.QueryEscape(cpuReviews[i%len(cpuReviews)]))
		if !comments {
			terms := make([]string, 6)
			for j := range terms {
				terms[j] = cpuWords[(i*7+j)%len(cpuWords)]
			}
			f = fmt.Sprintf("q%d=%s", i%10, strings.Join(terms, "+"))
		}
		if i > 0 {
			f = "&" + f
		}
		if len(q)+len(f) > 8180 {
			return cpuCase{name, "GET", "/search?" + q, "", ""}
		}
		q += f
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

// managedUnits returns the cost units the managed rules of cfg are charged
// for request c: the smallest ManagedBudget that pays for them.
func managedUnits(t *testing.T, cfg *edgeconfig.Config, c cpuCase) int {
	t.Helper()
	lo, hi := 0, policy.MaxManagedPhaseCost // lo is too small, hi enough
	for hi-lo > 1 {
		if mid := lo + (hi-lo)/2; overBudget(t, cfg, c, mid) {
			lo = mid
		} else {
			hi = mid
		}
	}
	return hi
}

// overBudget reports whether request c runs the managed rules of cfg out of
// a ManagedBudget of units. In log mode a rule the budget cannot pay for is
// skipped and its units stay for the next, so the answer is monotonic.
func overBudget(t *testing.T, cfg *edgeconfig.Config, c cpuCase, units int) bool {
	t.Helper()
	te := newTestEnv(t, Options{ManagedBudget: units, ZoneCPUShare: -1}, cfg)
	te.do(req(c.method, c.target, c.body))
	return te.rt.Stats().BudgetExceeded != 0
}

// TestPolicyCPUCases checks what BenchmarkPolicyCPU's benign requests
// stand for. None of them matches a managed rule at paranoia 1. The
// literal-free ones hold none of the managed regexes' literals, so that
// each prefiltered regex costs only its scan; the ones with English text
// (cpuTextCases) make some of these regexes run, which shows in the cost
// units the managed rules are charged: more than four times those of the
// literal-free request of the same shape (a regex that runs is charged
// about its program's size times the input's length, a scan a unit per
// six bytes and pass). Figures measured on literal-free requests alone
// overstate what the prefilters save on ordinary traffic, so the
// benchmark has both.
func TestPolicyCPUCases(t *testing.T) {
	cfg := cpuConfig(t, 1, "")
	free := map[bool]cpuCase{} // the literal-free requests, by whether they have a body
	for _, c := range cpuCases() {
		if c.name == "post-json-2k" || c.name == "get-query-8k" {
			free[c.body != ""] = c
		}
	}
	te := newTestEnv(t, Options{ZoneCPUShare: -1}, cfg)
	managedMatches := func(c cpuCase) uint64 { // the matches, less the execute rule's
		before := te.rt.Stats().Matches
		te.do(req(c.method, c.target, c.body))
		return te.rt.Stats().Matches - before - 1
	}
	for _, c := range append([]cpuCase{free[true], free[false]}, cpuTextCases()...) {
		if n := managedMatches(c); n != 0 {
			t.Errorf("%s matched %d managed rules at paranoia 1", c.name, n)
		}
	}
	if managedMatches(cpuCase{"sqli", "GET", "/search?q=1'+or+'1'='1", "", ""}) == 0 {
		t.Fatal("an injection matched no managed rule, so the check above proves nothing")
	}
	units := map[bool]int{true: managedUnits(t, cfg, free[true]), false: managedUnits(t, cfg, free[false])}
	n := map[bool]int{}
	for _, c := range cpuTextCases() {
		body := c.body != ""
		n[body]++
		if !overBudget(t, cfg, c, 4*units[body]) {
			t.Errorf("%s is charged at most four times the %d units of %s: its text makes no prefiltered regex run", c.name, units[body], free[body].name)
		}
	}
	if n[true] == 0 || n[false] == 0 {
		t.Errorf("BenchmarkPolicyCPU needs benign JSON bodies and 8 KiB queries with English text (it has %d and %d)", n[true], n[false])
	}
}
