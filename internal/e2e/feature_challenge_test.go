package e2e

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"html"
	"math/bits"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/edge"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/testenv"
)

// clearanceCookie is the edge's challenge clearance cookie.
const clearanceCookie = "__edge_clearance"

// interstitial is what a visitor needs from a challenge page.
type interstitial struct {
	action, exp, salt, returnURL string
	value                        string // the challenge value the proof of work hashes
	difficulty                   int    // leading zero bits required
}

var (
	reAction = regexp.MustCompile(`<form id="f" method="POST" action="([^"]+)">`)
	reField  = regexp.MustCompile(`<input type="hidden" name="([a-z]+)" value="([^"]*)">`)
	reScript = regexp.MustCompile(`var C="([0-9a-f]+)",D=(\d+),`)
)

// parseInterstitial extracts the form and the challenge from a challenge
// page, as its script would.
func parseInterstitial(t *testing.T, page string) interstitial {
	t.Helper()
	var ch interstitial
	m := reAction.FindStringSubmatch(page)
	s := reScript.FindStringSubmatch(page)
	if m == nil || s == nil {
		t.Fatalf("not a challenge page: %q", clipBody(page))
	}
	ch.action, ch.value = html.UnescapeString(m[1]), s[1]
	ch.difficulty, _ = strconv.Atoi(s[2])
	for _, f := range reField.FindAllStringSubmatch(page, -1) {
		v := html.UnescapeString(f[2])
		switch f[1] {
		case "exp":
			ch.exp = v
		case "salt":
			ch.salt = v
		case "url":
			ch.returnURL = v
		}
	}
	if ch.exp == "" || ch.salt == "" || ch.difficulty < 1 || ch.difficulty > 28 {
		t.Fatalf("challenge page without its fields: %+v", ch)
	}
	return ch
}

// solve does the visitor's proof of work: the smallest nonce n such that
// SHA-256(value + decimal n) has the required leading zero bits (what the
// interstitial's script computes). want false finds a nonce that fails.
func (ch interstitial) solve(want bool) string {
	for n := uint64(0); ; n++ {
		s := strconv.FormatUint(n, 10)
		sum := sha256.Sum256([]byte(ch.value + s))
		if (leadingZeros(sum[:]) >= ch.difficulty) == want {
			return s
		}
	}
}

// Layout of a clearance cookie value (unpadded base64url): a version
// byte, the expiry (Unix seconds, big endian), the bits and the address
// (16 bytes) of the visitor's prefix, then the HMAC-SHA256 of all that.
const (
	clearanceVersion    = 1
	clearanceExpiry     = 1
	clearancePrefixBits = 9
	clearancePrefixAddr = 10
	clearanceMAC        = 26
	clearanceLen        = clearanceMAC + sha256.Size
)

// forgeClearance decodes a real clearance value, lets edit change its
// bytes (the MAC stays unless edit changes it) and encodes it again. The
// result is well formed, so only the MAC check can refuse it.
func forgeClearance(t *testing.T, value string, edit func(raw []byte)) string {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(raw) != clearanceLen || raw[0] != clearanceVersion {
		t.Fatalf("clearance %q (%d bytes, %v) is not in the expected layout", value, len(raw), err)
	}
	edit(raw)
	return base64.RawURLEncoding.EncodeToString(raw)
}

// setClearancePrefix binds the clearance bytes raw to the /24 of the IPv4
// address ip.
func setClearancePrefix(raw []byte, ip netip.Addr) {
	p := netip.PrefixFrom(ip, 24).Masked()
	a := p.Addr().As16()
	raw[clearancePrefixBits] = byte(p.Bits())
	copy(raw[clearancePrefixAddr:clearanceMAC], a[:])
}

func leadingZeros(b []byte) int {
	n := 0
	for _, x := range b {
		if x != 0 {
			return n + bits.LeadingZeros8(x)
		}
		n += 8
	}
	return n
}

// form is the verification POST body for nonce.
func (ch interstitial) form(nonce string) string {
	return url.Values{"exp": {ch.exp}, "salt": {ch.salt}, "n": {nonce}, "url": {ch.returnURL}}.Encode()
}

// TestFeatureBotChallenge runs the challenge action end to end: the edge
// answers the interstitial (403, CSP, the challenge bound to the visitor's
// /24); solving its proof of work in Go and posting it to the verification
// endpoint sets the clearance cookie; with the cookie the visitor passes
// (and the origin never sees the cookie); the cookie does not work from
// another address prefix, nor once it has expired, nor forged (a MAC byte
// flipped, re-bound to another prefix, its expiry extended); a wrong proof,
// or a challenge posted from another prefix, earns no cookie.
func TestFeatureBotChallenge(t *testing.T) {
	clock := &offsetClock{}
	env := testenv.Start(t, testenv.Options{Edge: tuneEdges(func(_ int, o *edge.Options) { o.Now = clock.Now })})
	var mu sync.Mutex
	var cookies []string
	origin := env.Origin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		cookies = append(cookies, r.Header.Get("Cookie"))
		mu.Unlock()
		_, _ = w.Write([]byte("ok"))
	}))
	zone := webSite(t, env, "bot.test", nil, origin)
	env.WaitApplied(putRules(t, env, zone.ID, "firewall",
		model.Rule{ID: "challenge-login", Expression: `http.path starts_with "/login"`, Action: "challenge"}))

	a, b := env.HTTPClient(0), env.HTTPClientFrom(0, visitorB)
	const page = "http://www.bot.test/login?next=%2Fhome"
	challenged := func(what string, r response) interstitial {
		t.Helper()
		if r.status != http.StatusForbidden || r.header.Get(hdrEdgeError) != "challenged" || r.header.Get(hdrRuleID) != "challenge-login" ||
			!strings.HasPrefix(r.header.Get("Content-Type"), "text/html") || !strings.Contains(r.header.Get("Content-Security-Policy"), "script-src 'nonce-") {
			t.Fatalf("%s: %s CSP %q; want the challenge interstitial of challenge-login", what, r.describe(), r.header.Get("Content-Security-Policy"))
		}
		return parseInterstitial(t, r.body)
	}
	verify := func(client *http.Client, ch interstitial, nonce string) response {
		t.Helper()
		return send(t, client, visit{method: "POST", url: "http://www.bot.test" + ch.action, body: ch.form(nonce),
			header: map[string]string{"Content-Type": "application/x-www-form-urlencoded"}})
	}
	noCookie := func(what string, r response) {
		t.Helper()
		if r.status != http.StatusForbidden || r.header.Get(hdrEdgeError) != "challenged" || r.header.Get("Set-Cookie") != "" {
			t.Errorf("%s: %s Set-Cookie %q; want 403 challenged without a cookie", what, r.describe(), r.header.Get("Set-Cookie"))
		}
	}

	expectOrigin(t, "a page the rule does not match", send(t, a, visit{url: "http://www.bot.test/home"}), "ok")
	ch := challenged("first visit", send(t, a, visit{url: page}))
	if ch.action != "/.well-known/edge-challenge/verify" || ch.returnURL != "/login?next=%2Fhome" {
		t.Fatalf("interstitial posts to %q and returns to %q", ch.action, ch.returnURL)
	}

	// Wrong proofs of work, and a right one from another /24, are refused.
	noCookie("insufficient proof of work", verify(a, ch, ch.solve(false)))
	nonce := ch.solve(true)
	noCookie("solution posted from another prefix", verify(b, ch, nonce))
	tampered := ch
	tampered.exp = strconv.FormatInt(time.Now().Add(4*time.Minute).Unix(), 10)
	noCookie("tampered expiry", verify(a, tampered, nonce))

	r := verify(a, ch, nonce)
	var clearance *http.Cookie
	for _, c := range (&http.Response{Header: r.header}).Cookies() {
		if c.Name == clearanceCookie {
			clearance = c
		}
	}
	if r.status != http.StatusSeeOther || r.header.Get("Location") != ch.returnURL || clearance == nil || !clearance.HttpOnly || clearance.Path != "/" {
		t.Fatalf("solved challenge: %s Location %q cookie %+v; want 303 to %s with an HttpOnly clearance cookie", r.describe(), r.header.Get("Location"), clearance, ch.returnURL)
	}
	withCookie := map[string]string{"Cookie": "theme=dark; " + clearanceCookie + "=" + clearance.Value}

	// The clearance passes the challenge; the origin gets the visitor's
	// other cookies but not the clearance.
	for i := range 3 {
		expectOrigin(t, "cleared visitor "+strconv.Itoa(i), send(t, a, visit{url: page, header: withCookie}), "ok")
	}
	mu.Lock()
	last := ""
	if len(cookies) > 0 {
		last = cookies[len(cookies)-1]
	}
	mu.Unlock()
	if last != "theme=dark" {
		t.Errorf("the origin got Cookie %q, want only theme=dark", last)
	}
	// Bound to the visitor's /24: useless from another prefix.
	challenged("the cookie from another prefix", send(t, b, visit{url: page, header: withCookie}))
	// Forged cookies are no clearance either: the MAC covers every field.
	forged := func(what string, client *http.Client, edit func(raw []byte)) {
		t.Helper()
		v := forgeClearance(t, clearance.Value, edit)
		challenged(what, send(t, client, visit{url: page, header: map[string]string{"Cookie": clearanceCookie + "=" + v}}))
	}
	forged("forged cookie: one MAC byte flipped", a, func(raw []byte) { raw[len(raw)-1] ^= 1 })
	forged("forged cookie: re-bound to another prefix", b, func(raw []byte) { setClearancePrefix(raw, visitorB) })

	// The clearance expires (30 minutes); the edge's clock moves on.
	clock.Advance(31 * time.Minute)
	ch2 := challenged("expired cookie", send(t, a, visit{url: page, header: withCookie}))
	forged("forged cookie: expiry extended", a, func(raw []byte) {
		binary.BigEndian.PutUint64(raw[clearanceExpiry:clearancePrefixBits], uint64(clock.Now().Add(10*time.Minute).Unix()))
	})
	// A new challenge can be solved again; a return URL pointing off the
	// site (scheme-relative) is replaced by "/".
	ch2.returnURL = "//evil.test/login"
	if r := verify(a, ch2, ch2.solve(true)); r.status != http.StatusSeeOther || r.header.Get("Location") != "/" {
		t.Fatalf("second challenge with an off-site return URL: %s Location %q; want 303 to /", r.describe(), r.header.Get("Location"))
	}
}
