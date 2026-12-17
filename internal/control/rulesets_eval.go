package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/Praximations/cloudflare/internal/compile"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/policy"
	"github.com/Praximations/cloudflare/internal/store"
)

// TestRules evaluates a sample request against a zone's rules without
// side effects. The zone is compiled exactly as for the edges (enabled
// rules plus the rules its settings imply), and each rule's expression is
// evaluated against a policy.StaticEnv built from the request.
//
// Derived fields (everything else is unknown unless given in Signals):
//
//	http.method               Method ("GET" when empty)
//	http.host                 the URL's host, lowercased, without port
//	http.scheme, ssl          from the URL scheme; tls.version is "TLSv1.3" for https, "" for http
//	http.version              "HTTP/1.1"
//	http.path.raw, http.query the URL's path and query exactly as written
//	http.uri                  path.raw + "?" + query (no "?" without a query)
//	http.path                 path.raw percent-decoded with "." and ".." segments
//	                          resolved; an approximation of the edge's normalisation
//	http.user_agent, http.referer, http.cookie, http.request.content_type
//	                          the corresponding headers ("" when absent)
//	http.request.headers[k]   every header, names lowercased ("" when absent)
//	http.request.cookies[k]   from the Cookie header ("" when absent)
//	http.request.args[k]      decoded query arguments joined with ", " ("" when absent)
//	http.request.content_length  Content-Length, else the body length, else -1
//	http.request.body         Body; unknown when Body is absent
//	ip.src                    ClientIP; unknown when empty
//	zone.name                 the zone's name
//
// Signals set (or override) any field: keys are field references in
// expression syntax (`bot.score`, `auth.claims["sub"]`), values JSON
// strings, integers or booleans (IP fields take strings); null is unknown.
type RuleTestRequest struct {
	Method   string                     `json:"method"`
	URL      string                     `json:"url"`
	Headers  map[string]string          `json:"headers,omitempty"`
	ClientIP string                     `json:"client_ip,omitempty"`
	Body     *string                    `json:"body,omitempty"`
	Signals  map[string]json.RawMessage `json:"signals,omitempty"`
}

// Rule test limits.
const (
	maxTestURLLen      = 8192
	maxTestHeaders     = 100
	maxTestHeaderBytes = 8192
	maxTestBodyBytes   = 64 << 10
	maxTestSignals     = 100
)

// RuleTestResult is the outcome of TestRules.
type RuleTestResult struct {
	Phases []PhaseTestResult `json:"phases"`
	// FirstTerminating is the first rule that would end the request with
	// an edge response (block, challenge without clearance, a blocking
	// managed rule); nil when the request passes.
	FirstTerminating *TerminatingRule `json:"first_terminating"`
	// Fields are the derived field values (rendered), for inspection.
	Fields map[string]string `json:"fields"`
}

// PhaseTestResult holds the outcomes of one phase's rules, in order.
type PhaseTestResult struct {
	Phase string            `json:"phase"`
	Rules []RuleTestOutcome `json:"rules"`
}

// RuleTestOutcome is the evaluation of one rule.
type RuleTestOutcome struct {
	RuleID string `json:"rule_id"`
	Action string `json:"action"`
	// Result is the expression's three-valued result: "true", "false" or
	// "unknown". Every rule is evaluated, reached or not.
	Result   string `json:"result"`
	Simulate bool   `json:"simulate,omitempty"`
	// Reached reports whether the pipeline would evaluate the rule: no
	// earlier rule terminated the request, ended its phase (allow) or
	// skipped it.
	Reached bool   `json:"reached"`
	Error   string `json:"error,omitempty"`
	// Managed holds, for an execute rule, the managed rules it runs
	// (paranoia and disabled rules applied); their Action is the action
	// they would take (log for a ruleset executed in log mode).
	Managed []RuleTestOutcome `json:"managed,omitempty"`
}

// TerminatingRule names the rule that ends a request.
type TerminatingRule struct {
	Phase         string `json:"phase"`
	RuleID        string `json:"rule_id"`
	ManagedRuleID string `json:"managed_rule_id,omitempty"`
	Action        string `json:"action"`
}

// TestRules evaluates req against the compiled rules of zone zoneID. It is
// read-only. Rate-limit rules report whether they would count the request;
// whether a counter is over its limit cannot be known here, so they never
// terminate. For a zone-scoped call (WithZoneScope) a list not shared with
// the zone is unknown: a rule naming one evaluates to unknown with the
// compiler's "unknown list" error, whatever the request (sharing.go).
func (s *Service) TestRules(ctx context.Context, zoneID string, req RuleTestRequest) (*RuleTestResult, error) {
	var (
		pol   *edgeconfig.Policy
		sets  policy.Sets
		kinds map[string]string
		z     *model.Zone
	)
	err := s.store.View(ctx, func(tx store.Tx) error {
		var err error
		if z, err = getZone(tx, zoneID); err != nil {
			return err
		}
		cz, f, err := s.compileZoneWith(tx, z, nil)
		if err != nil {
			return err
		}
		pol, kinds = cz.Policy, f.ListKinds
		scoped := zoneScoped(ctx)
		if scoped {
			if kinds, err = sharedListKinds(tx, z.ID, kinds); err != nil {
				return err
			}
		}
		sets, err = policySets(tx, pol, kinds, scoped)
		return err
	})
	if err != nil {
		return nil, err
	}
	env, fields, err := buildTestEnv(z, req)
	if err != nil {
		return nil, err
	}
	res := &RuleTestResult{Phases: []PhaseTestResult{}, Fields: fields}
	if pol == nil {
		return res, nil
	}
	ev := &testEvaluator{env: env, kinds: kinds, sets: sets, skipped: map[string]bool{}}
	for _, ph := range pol.Phases {
		res.Phases = append(res.Phases, ev.phase(ph))
	}
	res.FirstTerminating = ev.terminating
	return res, nil
}

// testEvaluator walks a compiled policy the way the edge pipeline does.
type testEvaluator struct {
	env         policy.Env
	kinds       map[string]string // list name -> kind
	sets        policy.Sets
	skipped     map[string]bool // phases skipped by allow or skip
	stopped     bool            // a terminating rule fired
	terminating *TerminatingRule
}

func (ev *testEvaluator) phase(ph edgeconfig.Phase) PhaseTestResult {
	out := PhaseTestResult{Phase: ph.Name, Rules: make([]RuleTestOutcome, 0, len(ph.Rules))}
	phaseOver := false
	for _, r := range ph.Rules {
		o := RuleTestOutcome{RuleID: r.ID, Action: r.Action, Simulate: r.Simulate}
		o.Reached = !ev.stopped && !phaseOver && !ev.skipped[ph.Name]
		t, err := ev.eval(r.Expression)
		o.Result = t.String()
		if err != nil {
			o.Error = err.Error()
		}
		if r.Action == policy.ActionExecute && r.Params != nil && r.Params.Execute != nil {
			o.Managed = ev.execute(ph.Name, r, o.Reached && t == policy.True && !r.Simulate)
		}
		if o.Reached && t == policy.True && !r.Simulate {
			switch r.Action {
			case policy.ActionBlock:
				ev.stop(ph.Name, r.ID, "", r.Action)
			case policy.ActionChallenge:
				if !ev.cleared() {
					ev.stop(ph.Name, r.ID, "", r.Action)
				}
			case policy.ActionAllow:
				phaseOver = true
				if policy.IsSecurityPhase(ph.Name) {
					for _, p := range policy.Phases() {
						if policy.IsSecurityPhase(p) && policy.PhaseIndex(p) > policy.PhaseIndex(ph.Name) {
							ev.skipped[p] = true
						}
					}
				}
			case policy.ActionSkip:
				if r.Params != nil {
					for _, p := range r.Params.Phases {
						ev.skipped[p] = true
					}
				}
			}
		}
		out.Rules = append(out.Rules, o)
	}
	return out
}

// execute evaluates the managed rules an execute rule runs; active
// reports whether the execute rule itself fires.
func (ev *testEvaluator) execute(phase string, r edgeconfig.Rule, active bool) []RuleTestOutcome {
	ex := r.Params.Execute
	rules, err := managedPrograms(ex.Ruleset)
	if err != nil {
		return []RuleTestOutcome{{RuleID: ex.Ruleset, Result: policy.Unknown.String(), Error: err.Error()}}
	}
	paranoia := max(ex.Paranoia, 1)
	out := []RuleTestOutcome{}
	for _, m := range rules {
		if m.rule.Paranoia > paranoia || slices.Contains(ex.Disabled, m.rule.ID) {
			continue
		}
		action := m.rule.Action
		if ex.Mode == policy.ActionLog {
			action = policy.ActionLog
		}
		o := RuleTestOutcome{RuleID: m.rule.ID, Action: action, Reached: active && !ev.stopped}
		t, err := m.prog.EvalTri(ev.env, ev.sets, nil)
		o.Result = t.String()
		if err != nil {
			o.Error = err.Error()
		}
		if o.Reached && t == policy.True && action == policy.ActionBlock {
			ev.stop(phase, r.ID, m.rule.ID, action)
		}
		out = append(out, o)
	}
	return out
}

func (ev *testEvaluator) stop(phase, ruleID, managedID, action string) {
	if ev.stopped {
		return
	}
	ev.stopped = true
	ev.terminating = &TerminatingRule{Phase: phase, RuleID: ruleID, ManagedRuleID: managedID, Action: action}
}

// cleared reports whether the visitor holds a challenge clearance
// (bot.cleared known true).
func (ev *testEvaluator) cleared() bool {
	ref, err := policy.ParseFieldRef("bot.cleared")
	if err != nil {
		return false
	}
	v := ev.env.Get(ref)
	return v.Known && v.Type == policy.TBool && v.Bool
}

// eval compiles and evaluates one expression of the compiled policy (a
// stored rule).
func (ev *testEvaluator) eval(expr string) (policy.Tri, error) {
	prog, err := policy.Compile(expr, policy.Options{Lists: ev.kinds, Stored: true})
	if err != nil {
		return policy.Unknown, err
	}
	return prog.EvalTri(ev.env, ev.sets, nil)
}

// policySets loads the lists a compiled policy references and builds their
// sets. A rule that does not compile with kinds fails it, unless skip: the
// rule then names a list kinds leaves out (a zone-scoped test), and its
// evaluation reports the error.
func policySets(tx store.Tx, pol *edgeconfig.Policy, kinds map[string]string, skip bool) (policy.Sets, error) {
	sets := policy.Sets{}
	if pol == nil {
		return sets, nil
	}
	names := map[string]bool{}
	for _, ph := range pol.Phases {
		for _, r := range ph.Rules {
			if !strings.Contains(r.Expression, "$") {
				continue
			}
			prog, err := policy.Compile(r.Expression, policy.Options{Lists: kinds, Stored: true})
			if err != nil && skip {
				continue
			}
			if err != nil {
				return nil, compileError(err)
			}
			for _, n := range prog.Lists() {
				names[n] = true
			}
		}
	}
	if len(names) == 0 {
		return sets, nil
	}
	heads, err := readListHeaders(tx)
	if err != nil {
		return nil, err
	}
	for _, h := range heads {
		if !names[h.Name] {
			continue
		}
		l, err := store.Get[*model.List](tx, model.KindList, h.ID)
		if err != nil {
			return nil, err
		}
		set, err := policy.NewSet(l.Kind, l.Items)
		if err != nil {
			return nil, fmt.Errorf("control: list %s: %w", l.Name, err)
		}
		sets[l.Name] = set
	}
	return sets, nil
}

// managedProgram is a compiled managed rule.
type managedProgram struct {
	rule edgeconfig.ManagedRule
	prog *policy.Program
}

var managedCache sync.Map // ruleset ID -> []managedProgram

// managedPrograms returns the compiled rules of managed ruleset id.
func managedPrograms(id string) ([]managedProgram, error) {
	if v, ok := managedCache.Load(id); ok {
		return v.([]managedProgram), nil
	}
	rs, ok, err := compile.ManagedRuleset(id)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("unknown managed ruleset %q", id)
	}
	out := make([]managedProgram, 0, len(rs.Rules))
	for _, r := range rs.Rules {
		prog, err := policy.Compile(r.Expression, policy.Options{})
		if err != nil {
			return nil, fmt.Errorf("managed rule %s: %w", r.ID, err)
		}
		out = append(out, managedProgram{rule: r, prog: prog})
	}
	managedCache.Store(id, out)
	return out, nil
}

// ---- the sample request ---------------------------------------------------------

// ruleTestEnv answers fields from a StaticEnv. Absent map entries of non-signal
// fields (headers, cookies, query arguments) are "", as on the edge;
// other absent fields are unknown.
type ruleTestEnv struct{ vals policy.StaticEnv }

func (e ruleTestEnv) Get(ref policy.FieldRef) policy.Value {
	if v, ok := e.vals[ref.String()]; ok {
		return v
	}
	if ref.Field.Map && !ref.Field.Signal && ref.Field.Type == policy.TString {
		return policy.StringValue("")
	}
	return policy.UnknownValue(ref.Field.Type)
}

// buildTestEnv derives the field values of req (see RuleTestRequest).
func buildTestEnv(z *model.Zone, req RuleTestRequest) (policy.Env, map[string]string, error) {
	ve := &model.ValidationError{}
	vals := policy.StaticEnv{}
	set := func(name string, v policy.Value) { vals[name] = v }

	method := strings.TrimSpace(req.Method)
	if method == "" {
		method = http.MethodGet
	}
	if len(method) > 32 || strings.ContainsAny(method, " \t\r\n") {
		ve.Add("method", "must be an HTTP method")
	}
	if len(req.URL) > maxTestURLLen {
		ve.Add("url", "longer than %d bytes", maxTestURLLen)
		return nil, nil, ve
	}
	scheme, rest, ok := strings.Cut(strings.TrimSpace(req.URL), "://")
	scheme = strings.ToLower(scheme)
	if !ok || (scheme != "http" && scheme != "https") {
		ve.Add("url", "must be an absolute http or https URL")
		return nil, nil, ve
	}
	rest, _, _ = strings.Cut(rest, "#")
	authority, target := rest, ""
	if i := strings.IndexAny(rest, "/?"); i >= 0 {
		authority, target = rest[:i], rest[i:]
	}
	u, err := url.Parse(scheme + "://" + authority + "/")
	if err != nil || u.Hostname() == "" {
		ve.Add("url", "has no valid host")
		return nil, nil, ve
	}
	rawPath, query, _ := strings.Cut(target, "?")
	if rawPath == "" {
		rawPath = "/"
	}
	uri := rawPath
	if query != "" {
		uri += "?" + query
	}
	set("http.method", policy.StringValue(method))
	set("http.host", policy.StringValue(strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")))
	set("http.scheme", policy.StringValue(scheme))
	set("http.version", policy.StringValue("HTTP/1.1"))
	set("http.path.raw", policy.StringValue(rawPath))
	set("http.path", policy.StringValue(normalizeTestPath(rawPath)))
	set("http.query", policy.StringValue(query))
	set("http.uri", policy.StringValue(uri))
	set("ssl", policy.BoolValue(scheme == "https"))
	tlsVersion := ""
	if scheme == "https" {
		tlsVersion = "TLSv1.3"
	}
	set("tls.version", policy.StringValue(tlsVersion))
	set("zone.name", policy.StringValue(z.Name))

	if len(req.Headers) > maxTestHeaders {
		ve.Add("headers", "more than %d headers", maxTestHeaders)
	}
	hdr := http.Header{}
	for k, v := range req.Headers {
		name := strings.ToLower(strings.TrimSpace(k))
		if name == "" || len(name) > 256 || len(v) > maxTestHeaderBytes {
			ve.Add("headers", "header %q: names must be 1-256 bytes and values at most %d bytes", clipText(k, 64), maxTestHeaderBytes)
			continue
		}
		hdr.Add(name, v)
		set(mapRef("http.request.headers", name), policy.StringValue(v))
	}
	get := func(name string) string { return hdr.Get(name) }
	set("http.user_agent", policy.StringValue(get("user-agent")))
	set("http.referer", policy.StringValue(get("referer")))
	set("http.cookie", policy.StringValue(get("cookie")))
	set("http.request.content_type", policy.StringValue(get("content-type")))
	for _, c := range (&http.Request{Header: http.Header{"Cookie": {get("cookie")}}}).Cookies() {
		key := mapRef("http.request.cookies", c.Name)
		if _, dup := vals[key]; !dup {
			set(key, policy.StringValue(c.Value))
		}
	}
	args, _ := url.ParseQuery(query) // best effort, like the edge
	for k, vs := range args {
		set(mapRef("http.request.args", k), policy.StringValue(strings.Join(vs, ", ")))
	}
	length := int64(-1)
	if cl := get("content-length"); cl != "" {
		if n, err := strconv.ParseInt(cl, 10, 64); err == nil && n >= 0 {
			length = n
		}
	} else if req.Body != nil {
		length = int64(len(*req.Body))
	}
	set("http.request.content_length", policy.IntValue(length))
	if req.Body != nil {
		if len(*req.Body) > maxTestBodyBytes {
			ve.Add("body", "longer than %d bytes", maxTestBodyBytes)
		}
		set("http.request.body", policy.StringValue(*req.Body))
	}
	if ip := strings.TrimSpace(req.ClientIP); ip != "" {
		a, err := netip.ParseAddr(ip)
		if err != nil || a.Zone() != "" {
			ve.Add("client_ip", "must be an IP address")
		} else {
			set("ip.src", policy.IPValue(a.Unmap()))
		}
	}

	if len(req.Signals) > maxTestSignals {
		ve.Add("signals", "more than %d signals", maxTestSignals)
	}
	for k, raw := range req.Signals {
		ref, err := policy.ParseFieldRef(k)
		if err != nil {
			ve.Add(fmt.Sprintf("signals[%q]", clipText(k, 64)), "%s", policy.FormatError(k, err))
			continue
		}
		v, err := signalValue(ref.Field.Type, raw)
		if err != nil {
			ve.Add(fmt.Sprintf("signals[%q]", ref.String()), "%s", err.Error())
			continue
		}
		set(ref.String(), v)
	}
	if err := ve.Err(); err != nil {
		return nil, nil, err
	}
	fields := make(map[string]string, len(vals))
	for k, v := range vals {
		fields[k] = renderValue(v)
	}
	return ruleTestEnv{vals: vals}, fields, nil
}

// mapRef renders the reference to key of map field name exactly as
// policy.FieldRef.String does, so StaticEnv lookups find it.
func mapRef(name, key string) string {
	f, _ := policy.LookupField(name)
	return policy.FieldRef{Name: name, Key: key, Field: f}.String()
}

// signalValue decodes a JSON signal value of type t (null is unknown).
func signalValue(t policy.Type, raw json.RawMessage) (policy.Value, error) {
	if string(raw) == "null" || len(raw) == 0 {
		return policy.UnknownValue(t), nil
	}
	switch t {
	case policy.TString:
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return policy.Value{}, errors.New("must be a string")
		}
		return policy.StringValue(s), nil
	case policy.TInt:
		var n int64
		if err := json.Unmarshal(raw, &n); err != nil {
			return policy.Value{}, errors.New("must be an integer")
		}
		return policy.IntValue(n), nil
	case policy.TBool:
		var b bool
		if err := json.Unmarshal(raw, &b); err != nil {
			return policy.Value{}, errors.New("must be true or false")
		}
		return policy.BoolValue(b), nil
	case policy.TIP:
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return policy.Value{}, errors.New("must be an IP address string")
		}
		a, err := netip.ParseAddr(s)
		if err != nil || a.Zone() != "" {
			return policy.Value{}, errors.New("must be an IP address string")
		}
		return policy.IPValue(a.Unmap()), nil
	}
	return policy.Value{}, errors.New("unsupported field type")
}

func renderValue(v policy.Value) string {
	if !v.Known {
		return "unknown"
	}
	switch v.Type {
	case policy.TString:
		return v.Str
	case policy.TInt:
		return strconv.FormatInt(v.Int, 10)
	case policy.TBool:
		return strconv.FormatBool(v.Bool)
	case policy.TIP:
		return v.IP.String()
	}
	return "?"
}

// normalizeTestPath percent-decodes p and resolves "." and ".." segments
// (RFC 3986 section 5.2.4), keeping duplicate slashes. Undecodable input
// is resolved as is.
func normalizeTestPath(p string) string {
	if d, err := url.PathUnescape(p); err == nil {
		p = d
	}
	var out []string
	segs := strings.Split(p, "/")
	for i, s := range segs {
		last := i == len(segs)-1
		switch s {
		case ".":
			if last {
				out = append(out, "")
			}
		case "..":
			if len(out) > 1 {
				out = out[:len(out)-1]
			}
			if last {
				out = append(out, "")
			}
		default:
			out = append(out, s)
		}
	}
	r := strings.Join(out, "/")
	if !strings.HasPrefix(r, "/") {
		r = "/" + r
	}
	return r
}
