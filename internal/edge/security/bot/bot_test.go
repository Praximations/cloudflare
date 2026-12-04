package bot

import (
	"bytes"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

var (
	t0  = time.Unix(1_700_000_000, 0)
	key = []byte("0123456789abcdef0123456789abcdef")
	ip4 = netip.MustParseAddr("198.51.100.7")
	ip6 = netip.MustParseAddr("2001:db8:1:2:3:4:5:6")
)

func TestScore(t *testing.T) {
	s, dropped := NewScorer(&edgeconfig.BotConfig{Version: "v1", BadUserAgents: []string{"Curl/", " python-requests ", "", strings.Repeat("x", 300)}})
	if dropped != 2 {
		t.Errorf("dropped = %d, want 2", dropped)
	}
	if s.Version() != "v1" {
		t.Errorf("Version = %q", s.Version())
	}
	browser := http.Header{
		"User-Agent":      {"Mozilla/5.0 (X11; Linux x86_64) Firefox/120.0"},
		"Accept":          {"text/html"},
		"Accept-Language": {"en"},
		"Accept-Encoding": {"gzip"},
	}
	without := func(names ...string) http.Header {
		h := browser.Clone()
		for _, n := range names {
			h.Del(n)
		}
		return h
	}
	tests := []struct {
		name  string
		h     http.Header
		proto int // minor version of HTTP/1.x; 2 = HTTP/2
		want  int
	}{
		{"full browser", browser, 1, 90},
		{"browser over h2", browser, 2, 90},
		{"browser without Accept", without("Accept"), 1, 60},
		{"browser without Accept-Language", without("Accept-Language"), 1, 65},
		{"browser without Accept-Encoding", without("Accept-Encoding"), 1, 75},
		{"browser without any", without("Accept", "Accept-Language", "Accept-Encoding"), 1, 20},
		{"browser over HTTP/1.0", browser, 0, 60},
		{"browser with nothing over HTTP/1.0", without("Accept", "Accept-Language", "Accept-Encoding"), 0, 1},
		{"bad user agent (case-insensitive)", http.Header{"User-Agent": {"curl/8.0"}}, 1, 1},
		{"bad user agent inside a browser UA", http.Header{"User-Agent": {"Mozilla/5.0 python-requests/2"}, "Accept": {"*/*"}}, 1, 1},
		{"empty user agent", http.Header{}, 1, 5},
		{"blank user agent", http.Header{"User-Agent": {"  "}}, 1, 5},
		{"sdk user agent", http.Header{"User-Agent": {"my-sdk/1.0"}}, 1, 30},
		{"sdk over HTTP/1.0", http.Header{"User-Agent": {"my-sdk/1.0"}}, 0, 20},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/", nil)
			r.Header = tc.h
			if tc.proto == 2 {
				r.ProtoMajor, r.ProtoMinor = 2, 0
			} else {
				r.ProtoMajor, r.ProtoMinor = 1, tc.proto
			}
			got, ok := s.Score(r)
			if !ok || got != tc.want {
				t.Errorf("Score = %d, %v; want %d", got, ok, tc.want)
			}
		})
	}
	var off *Scorer
	if n, ok := off.Score(httptest.NewRequest("GET", "/", nil)); ok || n != 0 {
		t.Errorf("nil scorer = %d, %v; want unknown", n, ok)
	}
	if s, _ := NewScorer(nil); s != nil {
		t.Error("NewScorer(nil) != nil")
	}
}

func TestClientPrefix(t *testing.T) {
	tests := map[string]string{
		"198.51.100.7":            "198.51.100.0/24",
		"::ffff:198.51.100.7":     "198.51.100.0/24",
		"2001:db8:1:2:3:4:5:6":    "2001:db8:1:2::/64",
		"fe80::1%eth0":            "fe80::/64",
		"2001:db8:1:2:ffff::1234": "2001:db8:1:2::/64",
	}
	for in, want := range tests {
		if got := ClientPrefix(netip.MustParseAddr(in)).String(); got != want {
			t.Errorf("ClientPrefix(%s) = %s, want %s", in, got, want)
		}
	}
	if ClientPrefix(netip.Addr{}).IsValid() {
		t.Error("prefix of the zero address is valid")
	}
}

func solve(t *testing.T, ch Challenge) string {
	t.Helper()
	n, ok := Solve(ch.Value, ch.Difficulty, 1<<24)
	if !ok {
		t.Fatal("no solution found")
	}
	return n
}

func TestChallengeRoundTrip(t *testing.T) {
	c := NewChallenger("zone1", key, 8)
	if c.Difficulty() != 8 {
		t.Fatalf("Difficulty = %d", c.Difficulty())
	}
	salt := [16]byte{0xab, 0xcd, 0xef}
	ch := c.Issue(ip4, t0, salt)
	if ch.Expires != t0.Add(ChallengeTTL).Unix() || ch.Difficulty != 8 || len(ch.Value) != 64 || len(ch.Salt) != 32 {
		t.Fatalf("challenge = %+v", ch)
	}
	nonce := solve(t, ch)
	exp := strconv.FormatInt(ch.Expires, 10)
	if err := c.Verify(ip4, t0.Add(time.Minute), exp, ch.Salt, nonce); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	// Same /24, different host: still accepted.
	if err := c.Verify(netip.MustParseAddr("198.51.100.200"), t0, exp, ch.Salt, nonce); err != nil {
		t.Errorf("Verify from the same /24: %v", err)
	}

	// A nonce that does not meet the difficulty.
	bad := "0"
	for i := 0; ; i++ {
		bad = strconv.Itoa(i)
		if LeadingZeroBits(PowHash(ch.Value, bad)) < 8 {
			break
		}
	}
	other := NewChallenger("zone2", key, 8)
	otherKey := NewChallenger("zone1", []byte("another key of sixteen+ bytes"), 8)
	tests := []struct {
		name string
		c    *Challenger
		ip   netip.Addr
		now  time.Time
		exp  string
		salt string
		n    string
		want error
	}{
		{"other prefix", c, netip.MustParseAddr("198.51.101.7"), t0, exp, ch.Salt, nonce, ErrInsufficientWork},
		{"other zone", other, ip4, t0, exp, ch.Salt, nonce, ErrInsufficientWork},
		{"other key", otherKey, ip4, t0, exp, ch.Salt, nonce, ErrInsufficientWork},
		{"expired", c, ip4, t0.Add(ChallengeTTL + time.Second), exp, ch.Salt, nonce, ErrExpired},
		{"expiry too far ahead", c, ip4, t0.Add(-time.Hour), exp, ch.Salt, nonce, ErrInvalid},
		{"tampered expiry", c, ip4, t0, strconv.FormatInt(ch.Expires-1, 10), ch.Salt, nonce, ErrInsufficientWork},
		{"tampered salt", c, ip4, t0, exp, strings.Repeat("0", 32), nonce, ErrInsufficientWork},
		{"weak nonce", c, ip4, t0, exp, ch.Salt, bad, ErrInsufficientWork},
		{"non-numeric expiry", c, ip4, t0, "soon", ch.Salt, nonce, ErrInvalid},
		{"uppercase salt", c, ip4, t0, exp, strings.ToUpper(ch.Salt), nonce, ErrInvalid},
		{"short salt", c, ip4, t0, exp, "abcd", nonce, ErrInvalid},
		{"empty nonce", c, ip4, t0, exp, ch.Salt, "", ErrInvalid},
		{"signed nonce", c, ip4, t0, exp, ch.Salt, "-1", ErrInvalid},
		{"long nonce", c, ip4, t0, exp, ch.Salt, strings.Repeat("1", 21), ErrInvalid},
		{"invalid ip", c, netip.Addr{}, t0, exp, ch.Salt, nonce, ErrInvalid},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.c.Verify(tc.ip, tc.now, tc.exp, tc.salt, tc.n); !errors.Is(err, tc.want) {
				t.Errorf("Verify = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestDifficultyDefault(t *testing.T) {
	for _, d := range []int{0, -1, MaxDifficulty + 1} {
		if got := NewChallenger("z", key, d).Difficulty(); got != DefaultDifficulty {
			t.Errorf("difficulty %d -> %d, want default", d, got)
		}
	}
}

func TestClearance(t *testing.T) {
	c := NewChallenger("zone1", key, 8)
	v4 := c.Clearance(ip4, t0)
	v6 := c.Clearance(ip6, t0)
	other := NewChallenger("zone2", key, 8)
	tamper := func(s string) string {
		b := []byte(s)
		b[5] ^= 1
		return string(b)
	}
	tests := []struct {
		name  string
		c     *Challenger
		value string
		ip    netip.Addr
		now   time.Time
		want  bool
	}{
		{"valid v4", c, v4, ip4, t0.Add(time.Minute), true},
		{"same /24", c, v4, netip.MustParseAddr("198.51.100.250"), t0, true},
		{"v4-mapped client", c, v4, netip.MustParseAddr("::ffff:198.51.100.9"), t0, true},
		{"other /24", c, v4, netip.MustParseAddr("198.51.99.7"), t0, false},
		{"valid v6", c, v6, ip6, t0, true},
		{"same /64", c, v6, netip.MustParseAddr("2001:db8:1:2::9"), t0, true},
		{"other /64", c, v6, netip.MustParseAddr("2001:db8:1:3::6"), t0, false},
		{"v6 cookie, v4 client", c, v6, ip4, t0, false},
		{"just before expiry", c, v4, ip4, t0.Add(ClearanceTTL - time.Second), true},
		{"expired", c, v4, ip4, t0.Add(ClearanceTTL), false},
		{"issued in the far future", c, v4, ip4, t0.Add(-time.Hour), false},
		{"other zone", other, v4, ip4, t0, false},
		{"tampered", c, tamper(v4), ip4, t0, false},
		{"empty", c, "", ip4, t0, false},
		{"garbage", c, "not base64 !!", ip4, t0, false},
		{"oversized", c, strings.Repeat("A", 200), ip4, t0, false},
		{"invalid client ip", c, v4, netip.Addr{}, t0, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.c.Cleared(tc.value, tc.ip, tc.now); got != tc.want {
				t.Errorf("Cleared = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestClearanceCookie(t *testing.T) {
	c := NewChallenger("zone1", key, 8)
	ck := c.ClearanceCookie(ip4, t0, true)
	if ck.Name != CookieName || ck.Path != "/" || !ck.HttpOnly || !ck.Secure || ck.SameSite != http.SameSiteLaxMode || ck.MaxAge != 1800 {
		t.Errorf("cookie = %+v", ck)
	}
	if c.ClearanceCookie(ip4, t0, false).Secure {
		t.Error("Secure set on a plain HTTP clearance")
	}
	r := httptest.NewRequest("GET", "/", nil)
	r.AddCookie(&http.Cookie{Name: CookieName, Value: "junk"})
	r.AddCookie(&http.Cookie{Name: CookieName, Value: ck.Value})
	if !c.ClearedRequest(r, ip4, t0) {
		t.Error("request with a valid cookie (after a junk one) not cleared")
	}
	if c.ClearedRequest(httptest.NewRequest("GET", "/", nil), ip4, t0) {
		t.Error("request without a cookie cleared")
	}
	// Only the first few cookies are examined.
	r = httptest.NewRequest("GET", "/", nil)
	for i := 0; i < maxCookiesSeen; i++ {
		r.AddCookie(&http.Cookie{Name: CookieName, Value: "junk"})
	}
	r.AddCookie(&http.Cookie{Name: CookieName, Value: ck.Value})
	if c.ClearedRequest(r, ip4, t0) {
		t.Error("cookie beyond the examined ones accepted")
	}
}

func TestSafeReturnURL(t *testing.T) {
	tests := map[string]bool{
		"/":                     true,
		"/a/b?c=d":              true,
		"/%2F%2Fevil.example":   true,
		"":                      false,
		"//evil.example/":       false,
		"/\\evil.example":       false,
		"https://evil.example/": false,
		"javascript:alert(1)":   false,
		"/a\nb":                 false,
		"/a\\b":                 false,
		"/" + strings.Repeat("a", MaxReturnURLLen): false,
	}
	for in, ok := range tests {
		if _, got := SafeReturnURL(in); got != ok {
			t.Errorf("SafeReturnURL(%q) = %v, want %v", in, got, ok)
		}
	}
}

func TestLeadingZeroBits(t *testing.T) {
	tests := []struct {
		b    []byte
		want int
	}{
		{[]byte{0x80}, 0},
		{[]byte{0x01}, 7},
		{[]byte{0, 0x40}, 9},
		{[]byte{0, 0, 0}, 24},
		{nil, 0},
	}
	for _, tc := range tests {
		if got := LeadingZeroBits(tc.b); got != tc.want {
			t.Errorf("LeadingZeroBits(%x) = %d, want %d", tc.b, got, tc.want)
		}
	}
}

// TestSHA256Constants checks the round constants embedded in the script:
// the first 32 bits of the fractional parts of the cube roots of the first
// 64 primes.
func TestSHA256Constants(t *testing.T) {
	primes := []int64{}
	for n := int64(2); len(primes) < 64; n++ {
		if big.NewInt(n).ProbablyPrime(0) {
			primes = append(primes, n)
		}
	}
	for i, p := range primes {
		// floor(frac(cbrt(p)) * 2^32) = floor(cbrt(p * 2^96)) mod 2^32.
		x := new(big.Int).Lsh(big.NewInt(p), 96)
		r := icbrt(x)
		want := uint32(new(big.Int).And(r, big.NewInt(0xffffffff)).Uint64())
		if sha256K[i] != want {
			t.Errorf("K[%d] = %#x, want %#x", i, sha256K[i], want)
		}
	}
}

// icbrt is the integer cube root (floor).
func icbrt(x *big.Int) *big.Int {
	lo, hi := big.NewInt(0), new(big.Int).Lsh(big.NewInt(1), uint(x.BitLen()/3+2))
	one := big.NewInt(1)
	for lo.Cmp(hi) < 0 {
		mid := new(big.Int).Add(lo, hi)
		mid.Add(mid, one).Rsh(mid, 1)
		cube := new(big.Int).Exp(mid, big.NewInt(3), nil)
		if cube.Cmp(x) <= 0 {
			lo = mid
		} else {
			hi = mid.Sub(mid, one)
		}
	}
	return lo
}

func TestPage(t *testing.T) {
	c := NewChallenger("zone1", key, 8)
	ch := c.Issue(ip4, t0, [16]byte{})
	page := string(Page(ch, `/x?a="><script>alert(1)</script>`, "NONCE123", "rid-1"))
	for _, want := range []string{
		`action="` + VerifyPath + `"`,
		`name="exp" value="` + strconv.FormatInt(ch.Expires, 10) + `"`,
		`name="salt" value="` + ch.Salt + `"`,
		`name="url" value="/x?a=&#34;&gt;&lt;script&gt;alert(1)&lt;/script&gt;"`,
		`<script nonce="NONCE123">`,
		`var C="` + ch.Value + `",D=8,`,
		"rid-1",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if strings.Count(page, "<script") != 1 {
		t.Error("the return URL injected markup")
	}
	if p := string(Page(ch, "//evil.example/", "n", "")); !strings.Contains(p, `name="url" value="/"`) {
		t.Error("unsafe return URL not replaced by /")
	}
	if csp := CSP("abc"); !strings.Contains(csp, "script-src 'nonce-abc'") || !strings.Contains(csp, "default-src 'none'") {
		t.Errorf("CSP = %q", csp)
	}
	// A crafted challenge value cannot break out of the script string.
	if s := Script(Challenge{Value: `abc";alert(1);"`, Difficulty: 8}); !strings.Contains(s, `var C="abcae1",D=8`) || strings.Contains(s, "alert") {
		t.Error("challenge value not sanitised")
	}
}

// TestScriptSolvesChallenge runs the interstitial's solver with Node.js
// (skipped when node is not installed) and checks its nonce with Verify.
func TestScriptSolvesChallenge(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	c := NewChallenger("zone1", key, 10)
	ch := c.Issue(ip4, t0, [16]byte{9})
	harness := `var form={elements:{n:{value:""}},submit:function(){console.log(this.elements.n.value);}};
globalThis.document={getElementById:function(){return form;}};
` + Script(ch)
	path := filepath.Join(t.TempDir(), "solve.js")
	if err := os.WriteFile(path, []byte(harness), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	cmd := exec.Command(node, path)
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		t.Fatalf("node: %v\n%s", err, out.String())
	}
	nonce := strings.TrimSpace(out.String())
	if err := c.Verify(ip4, t0, strconv.FormatInt(ch.Expires, 10), ch.Salt, nonce); err != nil {
		t.Fatalf("nonce %q from the script rejected: %v", nonce, err)
	}
	// The script finds the smallest nonce, like Solve.
	if want := solve(t, ch); nonce != want {
		t.Errorf("script nonce %s, Solve %s", nonce, want)
	}
}
