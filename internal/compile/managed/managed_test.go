package managed

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/policy"
)

// request is a corpus request (testdata/corpus.json): the URI is the raw
// request target (path and query as sent).
type request struct {
	Method  string            `json:"method,omitempty"`
	URI     string            `json:"uri"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"`
}

func (r request) String() string {
	b, _ := json.Marshal(r)
	return string(b)
}

// corpus is testdata/corpus.json, shared with internal/conformance, which
// runs the same requests through the edge.
type corpus struct {
	Comment string `json:"comment"`
	Samples map[string]struct {
		Match   []request `json:"match"`
		NoMatch []request `json:"no_match"`
	} `json:"samples"`
	// Attacks must each be blocked at paranoia 1.
	Attacks []request `json:"attacks"`
	// Benign requests match no paranoia-1 rule.
	Benign []request `json:"benign"`
}

var loadCorpus = sync.OnceValues(func() (*corpus, error) {
	b, err := os.ReadFile("testdata/corpus.json")
	if err != nil {
		return nil, err
	}
	var c corpus
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, err
	}
	return &c, nil
})

func testCorpus(t *testing.T) *corpus {
	t.Helper()
	c, err := loadCorpus()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// env evaluates a request with the edge's field semantics
// (internal/edge/security/env.go): http.uri is the raw target, http.path
// the percent-decoded path with dot-segments resolved, http.query the raw
// query, arguments are split on '&' and decoded with '+' as a space
// (several values joined with ", "), headers are case-insensitive. Fields
// no managed rule reads are unknown, so a test notices a new one.
type env struct {
	r              request
	rawPath, query string
}

func newEnv(t *testing.T, r request) *env {
	t.Helper()
	path, query, _ := strings.Cut(r.URI, "?")
	if ambiguousPath(path) {
		t.Fatalf("%s: the edge answers 400 ambiguous_path before the WAF runs; put the payload in the query", r)
	}
	return &env{r: r, rawPath: path, query: query}
}

func (e *env) header(name string) string {
	var vals []string
	for k, v := range e.r.Headers {
		if strings.EqualFold(k, name) {
			vals = append(vals, v)
		}
	}
	return strings.Join(vals, ", ")
}

func (e *env) Get(ref policy.FieldRef) policy.Value {
	switch ref.Name {
	case "http.method":
		if e.r.Method == "" {
			return policy.StringValue("GET")
		}
		return policy.StringValue(e.r.Method)
	case "http.uri":
		if e.query != "" {
			return policy.StringValue(e.rawPath + "?" + e.query)
		}
		return policy.StringValue(e.rawPath)
	case "http.path":
		return policy.StringValue(removeDotSegments(unescape(e.rawPath, false)))
	case "http.query":
		return policy.StringValue(e.query)
	case "http.user_agent":
		return policy.StringValue(e.header("User-Agent"))
	case "http.referer":
		return policy.StringValue(e.header("Referer"))
	case "http.cookie":
		return policy.StringValue(e.header("Cookie"))
	case "http.request.headers":
		return policy.StringValue(e.header(ref.Key))
	case "http.request.args":
		var vals []string
		for _, part := range strings.Split(e.query, "&") {
			if part == "" {
				continue
			}
			name, val, _ := strings.Cut(part, "=")
			if unescape(name, true) == ref.Key {
				vals = append(vals, unescape(val, true))
			}
		}
		return policy.StringValue(strings.Join(vals, ", "))
	case "http.request.body":
		return policy.StringValue(e.r.Body)
	}
	return policy.UnknownValue(ref.Field.Type)
}

// unescape decodes %XX escapes, keeping a '%' not followed by two hex
// digits; with plus, '+' is a space (as the edge's lenient decoding).
func unescape(s string, plus bool) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '+' && plus:
			b.WriteByte(' ')
		case c == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]):
			v, _ := strconv.ParseUint(s[i+1:i+3], 16, 8)
			b.WriteByte(byte(v))
			i += 2
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// removeDotSegments resolves "." and ".." segments (as the edge does for
// http.path; requests that have them never reach the WAF).
func removeDotSegments(p string) string {
	if !strings.Contains(p, "/.") {
		return p
	}
	segs := strings.Split(p[1:], "/")
	out := make([]string, 0, len(segs))
	for i, s := range segs {
		last := i == len(segs)-1
		switch s {
		case ".":
			if last {
				out = append(out, "")
			}
		case "..":
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
			if last {
				out = append(out, "")
			}
		default:
			out = append(out, s)
		}
	}
	return "/" + strings.Join(out, "/")
}

// ambiguousPath mirrors the edge ingress check (internal/edge/proxy):
// paths with ';', backslashes, encoded slashes or dot-segments are answered
// 400 before any rule runs.
func ambiguousPath(p string) bool {
	if p == "" || p[0] != '/' {
		return false
	}
	if strings.ContainsAny(p, ";\\") {
		return true
	}
	lp := strings.ToLower(p)
	if strings.Contains(lp, "%2f") || strings.Contains(lp, "%5c") {
		return true
	}
	for _, seg := range strings.Split(p[1:], "/") {
		switch strings.ReplaceAll(strings.ReplaceAll(seg, "%2e", "."), "%2E", ".") {
		case ".", "..":
			return true
		}
	}
	return false
}

func core(t *testing.T) edgeconfig.ManagedRuleset {
	t.Helper()
	rs, ok, err := Get(CoreID)
	if err != nil || !ok {
		t.Fatalf("Get(%s) = %v, %v", CoreID, ok, err)
	}
	return rs
}

func eval(t *testing.T, r edgeconfig.ManagedRule, q request) policy.Tri {
	t.Helper()
	prog, err := policy.Compile(r.Expression, policy.Options{})
	if err != nil {
		t.Fatalf("rule %s: %v", r.ID, err)
	}
	res, err := prog.EvalTri(newEnv(t, q), nil, nil)
	if err != nil {
		t.Fatalf("rule %s: %v", r.ID, err)
	}
	if res == policy.Unknown {
		t.Fatalf("rule %s on %s: unknown (the test env must know every field the rules read)", r.ID, q)
	}
	return res
}

// matching returns the rules of rs at most at paranoia level that match q.
func matching(t *testing.T, rs edgeconfig.ManagedRuleset, level int, q request) []edgeconfig.ManagedRule {
	t.Helper()
	var out []edgeconfig.ManagedRule
	for _, r := range rs.Rules {
		if r.Paranoia <= level && eval(t, r, q) == policy.True {
			out = append(out, r)
		}
	}
	return out
}

func TestCoreLoads(t *testing.T) {
	rs := core(t)
	if rs.ID != CoreID || rs.Version != CoreVersion {
		t.Fatalf("got %s %s", rs.ID, rs.Version)
	}
	if n := len(rs.Rules); n < 25 || n > 64 {
		t.Errorf("%d rules; want 25 to 64", n)
	}
	var progs []*policy.Program
	for _, r := range rs.Rules {
		prog, err := policy.Compile(r.Expression, policy.Options{})
		if err != nil {
			t.Fatalf("rule %s: %v", r.ID, err)
		}
		if prog.Cost() > policy.MaxManagedRuleCost {
			t.Errorf("rule %s costs %d, over policy.MaxManagedRuleCost %d (%s)", r.ID, prog.Cost(), policy.MaxManagedRuleCost, prog.CostDriver())
		}
		if len(prog.Lists()) != 0 {
			t.Errorf("rule %s references lists %v", r.ID, prog.Lists())
		}
		for _, f := range prog.Fields() {
			if strings.HasPrefix(f, "auth.") || strings.HasPrefix(f, "tls.client.") || strings.HasPrefix(f, "bot.") {
				t.Errorf("rule %s reads %s; managed rules must not depend on zone access or bot signals", r.ID, f)
			}
		}
		progs = append(progs, prog)
	}
	if c := policy.SumCost(progs...); c > policy.MaxManagedPhaseCost {
		t.Errorf("the ruleset costs %d, over policy.MaxManagedPhaseCost %d", c, policy.MaxManagedPhaseCost)
	}
	if err := Validate(rs); err != nil {
		t.Error(err)
	}
	all, err := Rulesets()
	if err != nil || len(all) != 1 || all[0].ID != CoreID {
		t.Fatalf("Rulesets() = %v, %v", all, err)
	}
	// Copies are deep.
	all[0].Rules[0].Tags[0] = "changed"
	if core(t).Rules[0].Tags[0] == "changed" {
		t.Error("Rulesets shares tag slices")
	}
	if _, ok, err := Get("nope"); ok || err != nil {
		t.Errorf("Get(nope) = %v, %v", ok, err)
	}
	if ok, _ := HasRule(CoreID, rs.Rules[0].ID); !ok {
		t.Error("HasRule misses a rule")
	}
	if ok, _ := HasRule(CoreID, "nope"); ok {
		t.Error("HasRule found an unknown rule")
	}
	if ok, _ := HasRule("nope", rs.Rules[0].ID); ok {
		t.Error("HasRule found a rule of an unknown ruleset")
	}
}

// Every rule has samples it must match and similar requests it must not.
func TestRuleSamples(t *testing.T) {
	rs := core(t)
	c := testCorpus(t)
	for _, r := range rs.Rules {
		t.Run(r.ID, func(t *testing.T) {
			s, ok := c.Samples[r.ID]
			if !ok || len(s.Match) == 0 || len(s.NoMatch) == 0 {
				t.Fatalf("no positive and negative samples for rule %s", r.ID)
			}
			for _, q := range s.Match {
				if got := eval(t, r, q); got != policy.True {
					t.Errorf("sample %s: %v, want true", q, got)
				}
			}
			for _, q := range s.NoMatch {
				if got := eval(t, r, q); got != policy.False {
					t.Errorf("negative sample %s: %v, want false", q, got)
				}
			}
		})
	}
	ids := map[string]bool{}
	for _, r := range rs.Rules {
		ids[r.ID] = true
	}
	for id := range c.Samples {
		if !ids[id] {
			t.Errorf("samples for unknown rule %s", id)
		}
	}
}

// No paranoia-1 rule (the default level, which blocks) matches ordinary
// traffic, including requests a review found blocked by earlier versions.
func TestBenignCorpus(t *testing.T) {
	rs := core(t)
	c := testCorpus(t)
	if len(c.Benign) < 50 {
		t.Fatalf("benign corpus has %d requests; want at least 50", len(c.Benign))
	}
	for _, q := range c.Benign {
		for _, r := range rs.Rules {
			switch got := eval(t, r, q); {
			case got == policy.True && r.Paranoia == 1:
				t.Errorf("paranoia-1 rule %s matches benign request %s", r.ID, q)
			case got == policy.True && r.Paranoia == 2:
				t.Logf("paranoia-2 rule %s matches benign request %s", r.ID, q)
			}
		}
	}
}

// Paranoia 1 blocks common SQL injection, command injection, XSS and
// Log4Shell payloads, including in bodies, cookies and headers.
func TestAttackCorpus(t *testing.T) {
	rs := core(t)
	c := testCorpus(t)
	for _, q := range c.Attacks {
		blocked := false
		for _, r := range matching(t, rs, 1, q) {
			blocked = blocked || r.Action == policy.ActionBlock
		}
		if !blocked {
			t.Errorf("attack %s is not blocked at paranoia 1", q)
		}
	}
}

// Every paranoia level adds rules: 1-3 block, 4 logs.
func TestParanoiaLevels(t *testing.T) {
	count := map[int]int{}
	blocks := map[int]int{}
	for _, r := range core(t).Rules {
		count[r.Paranoia]++
		if r.Action == policy.ActionBlock {
			blocks[r.Paranoia]++
		}
	}
	for level := 1; level <= MaxParanoia; level++ {
		if count[level] < 4 {
			t.Errorf("paranoia %d has %d rules; want at least 4", level, count[level])
		}
		if level < MaxParanoia && blocks[level] < 4 {
			t.Errorf("paranoia %d has %d blocking rules; want at least 4", level, blocks[level])
		}
	}
}

// maxManagedCost bounds the managed rules executed at the highest paranoia
// level: 85% of policy.MaxManagedPhaseCost (100M), so that the ceiling
// keeps at least 15% headroom over what the rules cost. On 2026-12-10
// they cost 74,884,422 units (75% of the ceiling), measured with the
// calibrated cost model (one unit about one regex NFA step, a character
// class weighing its lookup, a regex's prefilter scan a unit per 6 bytes;
// 74,802,466 before the scans were priced, 63,111,300 before classes were
// weighed, when the ceiling was 80M). Raising the
// ceiling, or the rules' cost past this bound, is a reviewed decision: at
// the edge the managed rules are evaluated within their static cost
// (Options.ManagedBudget, uncapped by default) and bounded in aggregate by
// the zone's policy CPU share, not by the zone's own budget. The managed
// cost never counts against a zone's own limits (policy.MaxPhaseCost).
const maxManagedCost = policy.MaxManagedPhaseCost * 85 / 100

func TestExecutedCost(t *testing.T) {
	rs := core(t)
	prev := 0
	for level := 1; level <= MaxParanoia; level++ {
		cost, ok, err := ExecutedCost(CoreID, level, nil)
		if err != nil || !ok {
			t.Fatalf("ExecutedCost(%d) = %v, %v", level, ok, err)
		}
		t.Logf("paranoia %d: executed cost %d (%.1f%% of the managed ceiling)", level, cost, 100*float64(cost)/policy.MaxManagedPhaseCost)
		if cost <= prev {
			t.Errorf("paranoia %d costs %d, not more than paranoia %d (%d)", level, cost, level-1, prev)
		}
		prev = cost
	}
	if prev > maxManagedCost {
		t.Errorf("the managed rules cost %d at paranoia %d; keep them under %d (85%% of policy.MaxManagedPhaseCost %d)", prev, MaxParanoia, maxManagedCost, policy.MaxManagedPhaseCost)
	}
	if c, _, _ := ExecutedCost(CoreID, 0, nil); c == 0 {
		t.Error("paranoia 0 must run the paranoia-1 rules")
	}
	var ids []string
	for _, r := range rs.Rules {
		ids = append(ids, r.ID)
	}
	if c, _, _ := ExecutedCost(CoreID, MaxParanoia, ids); c != 0 {
		t.Errorf("all rules disabled: cost %d", c)
	}
	full, _, _ := ExecutedCost(CoreID, 1, nil)
	one, _, _ := ExecutedCost(CoreID, 1, []string{CoreID + ":" + rs.Rules[0].ID})
	if one >= full {
		t.Errorf("disabling %s: cost %d, want less than %d", rs.Rules[0].ID, one, full)
	}
	if _, ok, err := ExecutedCost("nope", 1, nil); ok || err != nil {
		t.Errorf("unknown ruleset: %v, %v", ok, err)
	}
}

func TestValidateRejects(t *testing.T) {
	good := core(t)
	tests := []struct {
		name   string
		mutate func(*edgeconfig.ManagedRuleset)
		want   string
	}{
		{"no id", func(rs *edgeconfig.ManagedRuleset) { rs.ID = "" }, "required"},
		{"no rules", func(rs *edgeconfig.ManagedRuleset) { rs.Rules = nil }, "no rules"},
		{"bad id", func(rs *edgeconfig.ManagedRuleset) { rs.Rules[0].ID = "Bad ID" }, "invalid ID"},
		{"duplicate id", func(rs *edgeconfig.ManagedRuleset) { rs.Rules[1].ID = rs.Rules[0].ID }, "duplicate"},
		{"no description", func(rs *edgeconfig.ManagedRuleset) { rs.Rules[0].Description = "" }, "description"},
		{"bad action", func(rs *edgeconfig.ManagedRuleset) { rs.Rules[0].Action = "challenge" }, "action"},
		{"bad paranoia", func(rs *edgeconfig.ManagedRuleset) { rs.Rules[0].Paranoia = 5 }, "paranoia"},
		{"bad expression", func(rs *edgeconfig.ManagedRuleset) { rs.Rules[0].Expression = "http.nope == 1" }, "unknown field"},
		{"list reference", func(rs *edgeconfig.ManagedRuleset) { rs.Rules[0].Expression = "ip.src in $bad" }, "rule"},
		// About 800 instructions over 16 KiB of body: about 13.2M units.
		{"rule over the managed rule ceiling", func(rs *edgeconfig.ManagedRuleset) {
			rs.Rules[0].Expression = `http.request.body matches "[a-z]{800}"`
		}, "exceeds the managed rule limit"},
		// Every rule at about 6.6M units: far over the phase ceiling.
		{"set over the managed phase ceiling", func(rs *edgeconfig.ManagedRuleset) {
			for i := range rs.Rules {
				rs.Rules[i].Expression = fmt.Sprintf(`http.request.body matches "[a-z]{400}x%d"`, i)
			}
		}, "exceeds the managed phase limit"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			b, _ := json.Marshal(good)
			var rs edgeconfig.ManagedRuleset
			if err := json.Unmarshal(b, &rs); err != nil {
				t.Fatal(err)
			}
			tc.mutate(&rs)
			err := Validate(rs)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Validate = %v, want an error containing %q", err, tc.want)
			}
		})
	}
	if _, err := parse([]byte(`{"id":"x","version":"1","rules":[],"extra":1}`)); err == nil {
		t.Error("unknown fields must be rejected")
	}
}
