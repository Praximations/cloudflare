package policy

import (
	"net/netip"
	"testing"
)

// benchEnv is shaped like an edge Env: a switch over field names reading
// request state, no allocation.
type benchEnv struct {
	host, method, path, ua, apiKey string
	ip                             netip.Addr
	score, length                  int64
}

func (e *benchEnv) Get(ref FieldRef) Value {
	switch ref.Name {
	case "http.host":
		return StringValue(e.host)
	case "http.method":
		return StringValue(e.method)
	case "http.path":
		return StringValue(e.path)
	case "http.user_agent":
		return StringValue(e.ua)
	case "http.request.headers":
		if ref.Key == "x-api-key" {
			return StringValue(e.apiKey)
		}
		return StringValue("")
	case "http.request.content_length":
		return IntValue(e.length)
	case "ip.src":
		return IPValue(e.ip)
	case "bot.score":
		return IntValue(e.score)
	case "bot.verified":
		return BoolValue(false)
	case "ssl":
		return BoolValue(true)
	}
	return Value{}
}

// A typical 10-condition rule; every condition is true, so evaluation
// visits all of them.
const typicalRule = `http.host in {"example.com" "www.example.com"}
	and http.method in {"GET" "HEAD" "POST"}
	and not ip.src in {10.0.0.0/8 192.168.0.0/16 2001:db8::/32}
	and http.path starts_with "/api/"
	and lower(http.user_agent) contains "curl"
	and http.request.headers["x-api-key"] != ""
	and bot.score < 30
	and not bot.verified
	and http.request.content_length <= 1048576
	and ssl`

func newBenchEnv() *benchEnv {
	return &benchEnv{
		host: "www.example.com", method: "POST", path: "/api/v1/items",
		ua: "Mozilla/5.0 (compatible) curl/8.4.0", apiKey: "k-123",
		ip: netip.MustParseAddr("203.0.113.9"), score: 12, length: 512,
	}
}

func TestTypicalRuleMatches(t *testing.T) {
	p := mustCompile(t, typicalRule)
	if ok, err := p.Eval(newBenchEnv(), nil, nil); !ok || err != nil {
		t.Fatalf("typical rule: %v, %v", ok, err)
	}
	t.Logf("typical rule static cost %d", p.Cost())
}

func BenchmarkEvalTypicalRule(b *testing.B) {
	p := mustCompile(b, typicalRule)
	env := newBenchEnv()
	b.ReportAllocs()
	for b.Loop() {
		budget := Budget{Steps: MaxPhaseCost}
		if ok, err := p.Eval(env, nil, &budget); !ok || err != nil {
			b.Fatal(ok, err)
		}
	}
}

func BenchmarkEvalRegexRule(b *testing.B) {
	p := mustCompile(b, `http.path matches "^/api/v[0-9]+/items$" and lower(http.user_agent) matches "curl|wget|python"`)
	env := newBenchEnv()
	b.ReportAllocs()
	for b.Loop() {
		if ok, err := p.Eval(env, nil, nil); !ok || err != nil {
			b.Fatal(ok, err)
		}
	}
}

func BenchmarkEvalIPList(b *testing.B) {
	items := make([]string, 0, MaxListItems)
	for i := range MaxListItems {
		items = append(items, netip.AddrFrom4([4]byte{byte(i >> 16), byte(i >> 8), byte(i), 0}).String()+"/24")
	}
	set, err := NewIPSet(items)
	if err != nil {
		b.Fatal(err)
	}
	p := mustCompile(b, `ip.src in $bad_ips`)
	env := newBenchEnv()
	sets := Sets{"bad_ips": set}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := p.Eval(env, sets, nil); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCompileTypicalRule(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		if _, err := Compile(typicalRule, Options{}); err != nil {
			b.Fatal(err)
		}
	}
}
