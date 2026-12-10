package policy

import (
	"errors"
	"hash/fnv"
	"math/rand/v2"
	"net/netip"
	"testing"
)

var fuzzSeeds = []string{
	`ssl`,
	`http.host == "example.com" and not ip.src in {10.0.0.0/8 2001:db8::/32}`,
	`http.request.headers["X-A"] contains "x" || bot.score < 30`,
	`lower(url_decode(http.uri)) matches "(?i)union\\s+select"`,
	`known(bot.score) and len(http.path) > 3 and http.host in $names and ip.src in $bad_ips`,
	`(((ssl)))`,
	`ip.src in {::ffff:1.2.3.4/120, 1.2.3.4}`,
	`http.host == "\x41\n\t\"\\"`,
	`not not !bot.verified`,
	`http.host matches "a{1000}"`,
	`http.host == `,
	`ip.src == 1.2.3.4/8`,
	`$`,
	`"unterminated`,
	"\xff\xfe",
}

// FuzzCompile: Compile never panics; errors are *Error with an in-range
// position; compiled programs evaluate within their static cost.
func FuzzCompile(f *testing.F) {
	for _, s := range fuzzSeeds {
		f.Add(s)
	}
	sets := testSets(f)
	f.Fuzz(func(t *testing.T, expr string) {
		p, err := Compile(expr, testLists)
		if err != nil {
			var pe *Error
			if !errors.As(err, &pe) {
				t.Fatalf("Compile(%q) returned %T: %v", expr, err, err)
			}
			if pe.Pos < 0 || pe.Pos > len(expr) {
				t.Fatalf("Compile(%q): position %d out of range", expr, pe.Pos)
			}
			_ = FormatError(expr, err)
			return
		}
		if p.Cost() < 1 || p.Cost() > maxProgramCost {
			t.Fatalf("Compile(%q): cost %d", expr, p.Cost())
		}
		h := fnv.New64a()
		h.Write([]byte(expr))
		env := &randEnv{r: rand.New(rand.NewPCG(h.Sum64(), 1)), memo: map[string]Value{}}
		b := &Budget{Steps: p.Cost()}
		if _, err := p.EvalTri(env, sets, b); err != nil {
			t.Fatalf("Eval(%q) within static cost %d: %v", expr, p.Cost(), err)
		}
		if _, err := ParseFieldRef(expr); err != nil {
			var pe *Error
			if !errors.As(err, &pe) {
				t.Fatalf("ParseFieldRef(%q) returned %T", expr, err)
			}
		}
	})
}

var fuzzPrograms = []string{
	`http.host == "example.com" or http.host ends_with ".example.com"`,
	`lower(http.user_agent) contains "curl" and bot.score < 30`,
	`url_decode(http.query) matches "(?i)<script"`,
	`ip.src in {10.0.0.0/8 192.168.0.0/16 2001:db8::/32} or ip.src in $bad_ips`,
	`len(http.path) > 1024 or http.path contains ".." or http.request.headers["x-a"] == http.path`,
	`not known(bot.score) or bot.score in {1 2 3}`,
	`upper(http.host) in $names and http.host != ""`,
}

// FuzzEval: arbitrary request values never panic or exceed the static cost.
func FuzzEval(f *testing.F) {
	f.Add("example.com", "/a/../b", "curl/8", int64(12), []byte{10, 0, 0, 1}, uint8(0))
	f.Add("", "", "", int64(-1), []byte{}, uint8(0xff))
	f.Add("\xff\x00", "%zz%4", "%3Cscript", int64(1<<62), make([]byte, 16), uint8(0x55))
	progs := make([]*Program, len(fuzzPrograms))
	for i, src := range fuzzPrograms {
		progs[i] = mustCompile(f, src)
	}
	sets := testSets(f)
	f.Fuzz(func(t *testing.T, host, path, ua string, score int64, ip []byte, unknown uint8) {
		addr, _ := netip.AddrFromSlice(ip)
		env := StaticEnv{
			"http.host":                   StringValue(host),
			"http.path":                   StringValue(path),
			"http.query":                  StringValue(path),
			"http.user_agent":             StringValue(ua),
			`http.request.headers["x-a"]`: StringValue(ua),
			"bot.score":                   IntValue(score),
			"ip.src":                      IPValue(addr),
		}
		i := 0
		for k := range env {
			if unknown&(1<<(i%8)) != 0 {
				env[k] = Value{}
			}
			i++
		}
		for _, p := range progs {
			b := &Budget{Steps: p.Cost()}
			res, err := p.EvalTri(env, sets, b)
			if err != nil || res > Unknown || b.Steps < 0 {
				t.Fatalf("%s: %v, %v, steps %d", p.Source(), res, err, b.Steps)
			}
		}
	})
}
