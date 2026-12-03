package policy

import (
	"slices"
	"strings"
	"testing"
)

func TestPhasesAndActions(t *testing.T) {
	want := []string{"access", "firewall", "firewall_managed", "ratelimit", "cache"}
	if got := Phases(); !slices.Equal(got, want) {
		t.Fatalf("Phases() = %v, want %v", got, want)
	}
	Phases()[0] = "mutated"
	if Phases()[0] != "access" {
		t.Fatal("Phases() exposes internal state")
	}
	for i, p := range want {
		if PhaseIndex(p) != i {
			t.Errorf("PhaseIndex(%q) = %d, want %d", p, PhaseIndex(p), i)
		}
	}
	if PhaseIndex("nope") != -1 {
		t.Error("PhaseIndex of unknown phase")
	}
	if len(Actions()) != 8 {
		t.Errorf("Actions() = %v", Actions())
	}

	allowed := map[string][]string{
		"access":           {"allow", "block", "challenge", "log", "skip"},
		"firewall":         {"allow", "block", "challenge", "log", "skip"},
		"firewall_managed": {"execute", "log", "skip"},
		"ratelimit":        {"rate_limit", "log"},
		"cache":            {"cache", "log"},
	}
	for phase, acts := range allowed {
		if got := AllowedActions(phase); !slices.Equal(got, acts) {
			t.Errorf("AllowedActions(%q) = %v, want %v", phase, got, acts)
		}
		for _, a := range Actions() {
			err := ValidateAction(phase, a)
			if slices.Contains(acts, a) != (err == nil) {
				t.Errorf("ValidateAction(%q, %q) = %v", phase, a, err)
			}
		}
	}
	if AllowedActions("nope") != nil {
		t.Error("AllowedActions of unknown phase should be nil")
	}
	for _, tc := range []struct{ phase, action, msg string }{
		{"nope", "block", "unknown phase"},
		{"firewall", "explode", "unknown action"},
		{"cache", "block", "not allowed"},
	} {
		err := ValidateAction(tc.phase, tc.action)
		if err == nil || !strings.Contains(err.Error(), tc.msg) {
			t.Errorf("ValidateAction(%q, %q) = %v, want %q", tc.phase, tc.action, err, tc.msg)
		}
	}
}

func TestSecurityAndTerminating(t *testing.T) {
	for _, p := range Phases() {
		if IsSecurityPhase(p) != (p != PhaseCache) {
			t.Errorf("IsSecurityPhase(%q) = %v", p, IsSecurityPhase(p))
		}
	}
	if IsSecurityPhase("nope") {
		t.Error("unknown phase is not a security phase")
	}
	for _, a := range Actions() {
		want := a == ActionBlock || a == ActionChallenge || a == ActionRateLimit
		if IsTerminating(a) != want {
			t.Errorf("IsTerminating(%q) = %v", a, IsTerminating(a))
		}
	}
}

func TestValidateSkip(t *testing.T) {
	tests := []struct {
		phase   string
		targets []string
		msg     string // "" = valid
	}{
		{"access", []string{"firewall", "ratelimit"}, ""},
		{"firewall", []string{"cache"}, ""},
		{"access", nil, "at least one"},
		{"nope", []string{"cache"}, "unknown phase"},
		{"firewall", []string{"nope"}, "unknown phase"},
		{"firewall", []string{"firewall"}, "does not come after"},
		{"firewall", []string{"access"}, "does not come after"},
		{"access", []string{"cache", "cache"}, "duplicate"},
	}
	for _, tc := range tests {
		err := ValidateSkip(tc.phase, tc.targets)
		if tc.msg == "" {
			if err != nil {
				t.Errorf("ValidateSkip(%q, %v) = %v", tc.phase, tc.targets, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), tc.msg) {
			t.Errorf("ValidateSkip(%q, %v) = %v, want %q", tc.phase, tc.targets, err, tc.msg)
		}
	}
}

func TestFieldSchema(t *testing.T) {
	fs := Fields()
	if !slices.IsSortedFunc(fs, func(a, b Field) int { return strings.Compare(a.Name, b.Name) }) {
		t.Fatal("field table is not sorted by name")
	}
	required := []string{
		"http.host", "http.method", "http.scheme", "http.version", "http.path", "http.path.raw",
		"http.query", "http.uri", "http.user_agent", "http.referer", "http.cookie",
		"http.request.headers", "http.request.cookies", "http.request.args",
		"http.request.content_type", "http.request.content_length", "http.request.body",
		"ip.src", "ip.src.country", "ssl", "tls.version", "tls.client.verified", "tls.client.subject",
		"tls.client.fingerprint", "zone.name", "bot.score", "bot.verified", "bot.cleared",
		"auth.valid", "auth.method", "auth.subject", "auth.claims",
	}
	if len(fs) != len(required) {
		t.Errorf("schema has %d fields, want %d", len(fs), len(required))
	}
	for _, name := range required {
		f, ok := LookupField(name)
		if !ok {
			t.Errorf("field %q missing", name)
			continue
		}
		if f.Name != name || f.Cost < 1 {
			t.Errorf("field %+v", f)
		}
		if (f.Type == TString) != (f.MaxLen > 0) {
			t.Errorf("field %s: MaxLen %d for type %s", name, f.MaxLen, f.Type)
		}
	}
	types := map[string]Type{
		"http.request.content_length": TInt, "bot.score": TInt, "ip.src": TIP, "ssl": TBool,
		"tls.client.verified": TBool, "bot.verified": TBool, "bot.cleared": TBool, "auth.valid": TBool,
		"http.request.headers": TString, "auth.claims": TString,
	}
	for name, typ := range types {
		if f, _ := LookupField(name); f.Type != typ {
			t.Errorf("%s has type %s, want %s", name, f.Type, typ)
		}
	}
	for _, name := range []string{"http.request.headers", "http.request.cookies", "http.request.args", "auth.claims"} {
		if f, _ := LookupField(name); !f.Map {
			t.Errorf("%s should be a map", name)
		}
	}
	signals := []string{"http.request.body", "ip.src.country", "tls.client.verified", "tls.client.subject",
		"tls.client.fingerprint", "bot.score", "bot.verified", "bot.cleared", "auth.valid", "auth.method",
		"auth.subject", "auth.claims"}
	for _, f := range fs {
		if f.Signal != slices.Contains(signals, f.Name) {
			t.Errorf("%s: Signal = %v", f.Name, f.Signal)
		}
	}
	if body, _ := LookupField("http.request.body"); body.Cost < 50 {
		t.Errorf("body should be high cost, got %d", body.Cost)
	}
	if _, ok := LookupField("http.nope"); ok {
		t.Error("LookupField of unknown field")
	}
	fs[0].Name = "mutated"
	if Fields()[0].Name == "mutated" {
		t.Error("Fields() exposes internal state")
	}
}

func TestTypeString(t *testing.T) {
	for typ, want := range map[Type]string{TString: "String", TInt: "Int", TBool: "Bool", TIP: "IP", TInvalid: "Invalid", 99: "Invalid"} {
		if typ.String() != want {
			t.Errorf("%d.String() = %q", typ, typ.String())
		}
	}
	for tr, want := range map[Tri]string{False: "false", True: "true", Unknown: "unknown"} {
		if tr.String() != want {
			t.Errorf("Tri %d = %q", tr, tr.String())
		}
	}
}
