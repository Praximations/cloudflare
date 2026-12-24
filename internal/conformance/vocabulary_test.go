package conformance

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/compile"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/policy"
)

// vocabularyFile lists the values the control plane can put into the string
// members of a config that an edge interprets, and, for a value newer than
// frozenValues, the decision what an edge that does not know it does.
const vocabularyFile = "testdata/vocabulary.txt"

// frozenValues is the SHA-256 of the lines of vocabularyFile without a
// decision: the values the first edges that ignore unknown settings know.
const frozenValues = "0579b4c33b4ed01f1baecd66831ba4af7828081ce5b6f6c30f335dc98a58c647"

// vocabularySources hold the constants of all these values. The test asks
// the validators about every string in them, so it finds a new value without
// being told.
var vocabularySources = []string{"../model/*.go", "../policy/*.go", "../compile/*.go", "../compile/*/*.go", "../edgeconfig/*.go"}

const newValuesHelp = `new values, not in %s yet:

%s
Edges in use do not know them, and ignoring settings does not help: the
member is known, only its value is not. What such an edge does then is up to
the code that reads the member, and it mostly serves without the protection
or the choice the value stands for: an unknown mode is taken for a default,
and one rule that does not compile turns off every rule of its phase in that
zone. The requests then pass; but in the access phase, in a phase that reads
auth.* or tls.client.*, and with fail_mode closed they are refused with 503.
Read that code, decide, and add each line with ONE decision:

    <member> <value> = ignore: <what an edge that does not know the value does, and why that is safe>
    <member> <value> = requires: <name>
    <member> <value> = schema: <number>

requires  The edge refuses one service of the zones that need the name and
          serves everything else. A name that starts with "dns:" is for a
          value that concerns the zone's DNS answers: the edge answers
          REFUSED to every DNS query for the zone, and HTTP goes on. Any
          other name is for HTTP(S): the edge answers 503 for the zone's
          hosts, and DNS goes on. A value that concerns both needs a name of
          each kind; write one of them into the line. Add the names to
          implements (internal/edgeconfig/config.go) and, in the compiler, to
          Zone.Requires of every zone that uses the value.
schema    The edge refuses the whole config and keeps its old one, for every
          zone. The rollout halts and the edges that took the config go back,
          so while one connected edge is older, the value is in force nowhere
          and no tenant's change goes out. If older edges must not serve
          without it, use requires on every zone instead. Only for a value
          that belongs to no zone: raise SchemaVersion and return the number
          from RequiredSchema for the configs that use the value, and only
          for those.`

// vocabulary are the members and how the code that validates or emits their
// values is asked for them. all are the strings of vocabularySources.
var vocabulary = []struct {
	member string // as in internal/edgeconfig/testdata/contract.txt; after a ':' the part of its value
	values func(t *testing.T, all []string) []string
}{
	{"zones[].records:type", func(t *testing.T, _ []string) []string {
		var out []string
		for _, typ := range model.SupportedRecordTypes {
			out = append(out, string(typ))
		}
		for _, z := range compileWithWAF(t, model.WAFOff).Zones {
			for _, r := range z.Records {
				out = append(out, strings.Fields(r)[3])
			}
		}
		return out
	}},
	{"zones[].settings.ssl_mode", settingValues(func(s *model.ZoneSettings, v string) { s.SSLMode = model.SSLMode(v) })},
	{"zones[].settings.min_tls_version", settingValues(func(s *model.ZoneSettings, v string) { s.MinTLSVersion = v })},
	{"zones[].policy.phases[].name", func(*testing.T, []string) []string { return policy.Phases() }},
	{"zones[].policy.phases[].rules[].action", func(*testing.T, []string) []string {
		var out []string
		for _, p := range policy.Phases() {
			for _, a := range policy.AllowedActions(p) {
				out = append(out, p+"/"+a)
			}
		}
		return out
	}},
	{"zones[].policy.phases[].rules[].expression:field", func(*testing.T, []string) []string {
		var out []string
		for _, f := range policy.Fields() {
			kind := f.Type.String()
			if f.Map {
				kind = "map of " + kind
			}
			out = append(out, f.Name+" "+kind)
		}
		return out
	}},
	{"zones[].policy.phases[].rules[].expression:function", accepted(func(v string) bool {
		return exprWordRe.MatchString(v) && !isKeyword(v) && !strings.Contains(compileError(v+"(1)"), "unknown function")
	})},
	{"zones[].policy.phases[].rules[].expression:keyword", accepted(isKeyword)},
	{"zones[].policy.phases[].rules[].expression:operator", accepted(func(v string) bool {
		return exprSymbolRe.MatchString(v) &&
			(compileError("http.request.content_length "+v+" 1") == "" || compileError("ssl "+v+" ssl") == "" || compileError(v+" ssl") == "")
	})},
	{"zones[].policy.phases[].rules[].params.rate_limit.mitigation", accepted(func(v string) bool {
		_, err := compile.ValidateRules(policy.PhaseRateLimit, []model.Rule{{ID: "r", Expression: "ssl", Action: policy.ActionRateLimit,
			Params: &model.RuleParams{RateLimit: &model.RateLimitParams{
				Characteristics: []string{"ip.src"}, Period: model.Duration(time.Minute), Requests: 1, Mitigation: v,
			}}}}, nil)
		return err == nil
	})},
	{"zones[].policy.phases[].rules[].params.execute.mode", func(t *testing.T, all []string) []string {
		var out []string
		for _, mode := range settingValues(func(s *model.ZoneSettings, v string) { s.Security.WAF.Mode = v })(t, all) {
			pol := compileWithWAF(t, mode).Zones[0].Policy
			if pol == nil {
				continue // off
			}
			for _, ph := range pol.Phases {
				for _, r := range ph.Rules {
					if r.Params != nil && r.Params.Execute != nil {
						out = append(out, r.Params.Execute.Mode)
					}
				}
			}
		}
		return out
	}},
	{"zones[].policy.fail_mode", settingValues(func(s *model.ZoneSettings, v string) { s.Security.FailMode = v })},
	{"zones[].policy.bot.version", func(*testing.T, []string) []string { return []string{compile.BotConfigVersion} }},
	{"zones[].cache.query_string", settingValues(func(s *model.ZoneSettings, v string) { s.Cache.QueryString = v })},
	{"zones[].cache.purges[].kind", accepted(func(v string) bool {
		return (&model.PurgeState{Meta: model.Meta{ID: "z"}, ZoneID: "z", Purges: []model.Purge{{Kind: v, Values: []string{"v"}, At: time.Unix(1, 0)}}}).Validate() == nil
	})},
	{"zones[].access.jwt[].jwks:key", func(t *testing.T, all []string) []string {
		refused := func(kty, crv, why string) bool {
			doc, err := json.Marshal(map[string]any{"keys": []any{map[string]string{"kty": kty, "crv": crv}}})
			if err != nil {
				t.Fatal(err)
			}
			return strings.Contains(fmt.Sprint(model.ValidateJWKS(string(doc))), why)
		}
		var out []string
		for _, kty := range all {
			if refused(kty, "", "allowed") {
				continue
			}
			if !refused(kty, "", "curve") {
				out = append(out, kty)
				continue
			}
			for _, crv := range all {
				if !refused(kty, crv, "curve") {
					out = append(out, kty+" "+crv)
				}
			}
		}
		return out
	}},
	{"pools[].strategy", poolValues(func(p *model.Pool, v string) { p.Strategy = model.LBStrategy(v) })},
	{"pools[].health_check.type", poolValues(func(p *model.Pool, v string) {
		h := model.HealthCheck{}.WithDefaults()
		h.Type = v
		p.HealthCheck = &h
	})},
	{"pools[].origins[].address:scheme", func(_ *testing.T, all []string) []string {
		out := []string{"address"} // an IP address or a host name
		for _, v := range all {
			if scheme, _, ok := strings.Cut(v, ":"); ok && model.ValidateOriginAddress(v+"x") == nil {
				out = append(out, scheme+":")
			}
		}
		return out
	}},
	{"lists[].kind", accepted(func(v string) bool { return (&model.List{Name: "l", Kind: v}).Validate() == nil })},
	{"managed_rulesets[].rules[].action", func(t *testing.T, _ []string) []string {
		sets, err := compile.ManagedRulesets()
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, s := range sets {
			for _, r := range s.Rules {
				out = append(out, r.Action)
			}
		}
		return out
	}},
	{"tunnels[].name:tunnel-auth/1.mode", func(t *testing.T, all []string) []string {
		var out []string
		for _, v := range all {
			tun := &model.Tunnel{Name: "t", SecretSHA256: model.NoTunnelSecret, Auth: v}
			if tun.Validate() != nil {
				continue
			}
			entry, _ := compile.TunnelEntry(tun, time.Unix(1, 0))
			auth, err := entry.Auth()
			if err != nil {
				t.Fatalf("tunnel auth %q: %v", v, err)
			}
			out = append(out, auth.Mode)
		}
		return out
	}},
	{"tunnels[].name:tunnel-auth/1.keys[].alg", accepted(func(v string) bool {
		return (&model.Tunnel{Name: "t", SecretSHA256: model.NoTunnelSecret, Keys: []model.TunnelKey{{
			ID: strings.Repeat("0", 16), Alg: v, Fingerprint: "sha256:" + strings.Repeat("0", 64),
			PublicKeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY"})),
		}}}).Validate() == nil
	})},
}

// accepted returns the strings that ok accepts.
func accepted(ok func(v string) bool) func(*testing.T, []string) []string {
	return func(_ *testing.T, all []string) []string {
		return slices.DeleteFunc(slices.Clone(all), func(v string) bool { return !ok(v) })
	}
}

// settingValues returns the values of a zone setting that are valid.
func settingValues(set func(*model.ZoneSettings, string)) func(*testing.T, []string) []string {
	return accepted(func(v string) bool {
		s := model.DefaultZoneSettings()
		set(&s, v)
		return s.Validate() == nil
	})
}

// poolValues returns the values of a member of a pool that are valid.
func poolValues(set func(*model.Pool, string)) func(*testing.T, []string) []string {
	return accepted(func(v string) bool {
		p := &model.Pool{Name: "p", Strategy: model.LBRandom, MinHealthy: 1, Origins: []model.Origin{{Name: "o", Address: "192.0.2.1"}}}
		set(p, v)
		return p.Validate() == nil
	})
}

var (
	exprWordRe   = regexp.MustCompile(`^[a-z_][a-z0-9_]*(\.[a-z0-9_]+)*$`)
	exprSymbolRe = regexp.MustCompile(`^[[:punct:]]{1,3}$`)
)

// compileError returns why a policy expression does not compile, "" if it
// does.
func compileError(expr string) string {
	if _, err := policy.Compile(expr, policy.Options{}); err != nil {
		return err.Error()
	}
	return ""
}

// isKeyword reports whether v is a word of the policy language that is not
// taken for the name of a field.
func isKeyword(v string) bool {
	_, field := policy.LookupField(v)
	return exprWordRe.MatchString(v) && !field && !strings.Contains(compileError(v), "unknown field")
}

// compileWithWAF compiles a platform with one zone.
func compileWithWAF(t *testing.T, mode string) *edgeconfig.Config {
	t.Helper()
	z := &model.Zone{Meta: model.Meta{ID: "z"}, Name: "a.test", Settings: model.DefaultZoneSettings()}
	z.Settings.Security.WAF.Mode = mode
	c, err := compile.Compile(&compile.Input{Epoch: "e", Rev: 1, Now: time.Unix(1, 0), Zones: []*model.Zone{z}, Platform: compile.Platform{
		Zone:        "platform.test",
		Nameservers: []compile.Nameserver{{Host: "ns1.platform.test", Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.53"), netip.MustParseAddr("2001:db8::53")}}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// sourceStrings returns every string and character in vocabularySources,
// sorted.
func sourceStrings(t *testing.T) []string {
	var out []string
	for _, pattern := range vocabularySources {
		files, err := filepath.Glob(pattern)
		if err != nil || len(files) == 0 {
			t.Fatalf("no files match %s (%v)", pattern, err)
		}
		for _, name := range files {
			if strings.HasSuffix(name, "_test.go") {
				continue
			}
			f, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			ast.Inspect(f, func(n ast.Node) bool {
				if lit, ok := n.(*ast.BasicLit); ok && (lit.Kind == token.STRING || lit.Kind == token.CHAR) {
					v, err := strconv.Unquote(lit.Value)
					if err != nil {
						t.Fatal(err)
					}
					out = append(out, v)
				}
				return true
			})
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// TestVocabulary fails for a new value of a member that edges interpret until
// somebody decided what an edge that does not know the value does, and for a
// value that is gone.
func TestVocabulary(t *testing.T) {
	b, err := os.ReadFile(vocabularyFile)
	if err != nil {
		t.Fatal(err)
	}
	listed := map[string]bool{} // "<member> <value>": found in the code
	frozen := sha256.New()
	for l := range strings.Lines(string(b)) {
		l = strings.TrimSuffix(l, "\n")
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		value, decision, decided := strings.Cut(l, " = ")
		if _, ok := listed[value]; ok {
			t.Errorf("%s lists %q twice", vocabularyFile, value)
		}
		listed[value] = false
		if !decided {
			fmt.Fprintln(frozen, l)
		} else if err := checkDecision(decision); err != nil {
			t.Errorf("%s: %s: %v", vocabularyFile, value, err)
		}
	}
	if got := hex.EncodeToString(frozen.Sum(nil)); got != frozenValues {
		t.Errorf("the lines of %s without a decision changed. They are the values every edge knows: never add, change or remove one. "+
			"The line of a new value needs a decision (\" = ignore: ...\", \" = requires: ...\" or \" = schema: ...\").", vocabularyFile)
	}

	all := sourceStrings(t)
	var added strings.Builder
	for _, g := range vocabulary {
		values := g.values(t, all)
		if len(values) == 0 {
			t.Errorf("%s: no value found", g.member)
		}
		slices.Sort(values)
		for _, v := range slices.Compact(values) {
			key := g.member + " " + v
			if _, ok := listed[key]; !ok {
				fmt.Fprintf(&added, "    %s\n", key)
			}
			listed[key] = true
		}
	}
	if added.Len() > 0 {
		t.Errorf(newValuesHelp, vocabularyFile, added.String())
	}
	for value, found := range listed {
		if !found {
			t.Errorf("%s is gone. Stored settings, saved configs and older control planes still hold it: keep accepting it. "+
				"(If its constant moved to another package, add that to vocabularySources.)", value)
		}
	}
}

// checkDecision checks a decision as TestContract of internal/edgeconfig
// does.
func checkDecision(d string) error {
	verb, arg, _ := strings.Cut(d, ": ")
	if arg = strings.TrimSpace(arg); arg == "" || strings.HasPrefix(arg, "<") {
		return fmt.Errorf("the decision %q says nothing", d)
	}
	switch verb {
	case "ignore":
		return nil
	case "requires":
		if http, dns := edgeconfig.Unmet(&edgeconfig.Zone{Requires: []string{arg}}); len(http)+len(dns) > 0 {
			return fmt.Errorf("it requires %q, which this build does not name in implements (internal/edgeconfig/config.go)", arg)
		}
		return nil
	case "schema":
		if n, err := strconv.Atoi(arg); err != nil || n < 2 || n > edgeconfig.SchemaVersion {
			return fmt.Errorf("schema %q is not one after the first and up to SchemaVersion (%d)", arg, edgeconfig.SchemaVersion)
		}
		return nil
	}
	return fmt.Errorf("the decision %q is not \"ignore: <reason>\", \"requires: <name>\" or \"schema: <number>\"", d)
}
