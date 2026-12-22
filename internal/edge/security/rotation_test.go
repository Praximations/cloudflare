package security

import (
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	"github.com/Praximations/cloudflare/internal/edge/security/bot"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// Platform secret rotation at the edge: a zone's accept-only challenge
// keys ride in Policy.Bot.Version (edgeconfig.BotConfig.ChallengeAccept).

var (
	rotKeyOld = []byte("old zone challenge key, 32 bytes")
	rotKeyNew = []byte("new zone challenge key, 32 bytes")
)

func b64(k []byte) string { return base64.StdEncoding.EncodeToString(k) }

// rotationPolicy challenges every uncleared visitor; it signs with sign
// and accepts accept (nil: no extension).
func rotationPolicy(t *testing.T, sign string, accept []string) *edgeconfig.Policy {
	t.Helper()
	p := pol(phase("firewall", rule("ch", `not bot.cleared`, "challenge")))
	p.ChallengeKey = sign
	p.Bot = &edgeconfig.BotConfig{Version: "1", BadUserAgents: []string{"curl/"}}
	if accept != nil {
		if err := p.Bot.SetChallengeAccept(accept); err != nil {
			t.Fatal(err)
		}
	}
	return p
}

// status of a request carrying the clearance cookie value.
func clearedStatus(te *testEnv, value string) int {
	r := reqFrom("198.51.100.7:1", "/")
	r.Header.Set("Cookie", bot.CookieName+"="+value)
	rec, _ := te.do(r)
	return rec.Code
}

func TestViewChallengeAcceptKeys(t *testing.T) {
	ip := netipAddr("198.51.100.7:1")
	byOld := bot.NewChallenger(testZoneID, rotKeyOld, 8).Clearance(ip, t0)
	byNew := bot.NewChallenger(testZoneID, rotKeyNew, 8).Clearance(ip, t0)
	byOther := bot.NewChallenger(testZoneID, []byte("some other key of 32 bytes......"), 8).Clearance(ip, t0)
	for _, c := range []struct {
		name         string
		sign         []byte
		accept       []string
		old, new, ot int
	}{
		{"no rotation", rotKeyOld, nil, http.StatusOK, http.StatusForbidden, http.StatusForbidden},
		{"phase accept", rotKeyOld, []string{b64(rotKeyNew)}, http.StatusOK, http.StatusOK, http.StatusForbidden},
		{"phase sign", rotKeyNew, []string{b64(rotKeyOld)}, http.StatusOK, http.StatusOK, http.StatusForbidden},
		{"retired", rotKeyNew, nil, http.StatusForbidden, http.StatusOK, http.StatusForbidden},
	} {
		te := newTestEnv(t, Options{}, config(rotationPolicy(t, b64(c.sign), c.accept)))
		if w := te.view.Warnings(); len(w) != 0 {
			t.Errorf("%s: warnings %q", c.name, w)
		}
		for _, v := range []struct {
			what  string
			value string
			want  int
		}{{"old-key cookie", byOld, c.old}, {"new-key cookie", byNew, c.new}, {"other-key cookie", byOther, c.ot}} {
			if got := clearedStatus(te, v.value); got != v.want {
				t.Errorf("%s: %s: status %d, want %d", c.name, v.what, got, v.want)
			}
		}
		// New clearances are signed with the sign key.
		if got := te.view.zones[testZoneID].challenger.Clearance(ip, t0); got != bot.NewChallenger(testZoneID, c.sign, 8).Clearance(ip, t0) {
			t.Errorf("%s: clearance not made with the sign key", c.name)
		}
	}
}

// An unusable extension leaves the zone with its sign key only (fail
// closed: visitors cleared with another key are re-challenged), warns in
// fixed text, and never shows key material.
func TestViewMalformedChallengeExtension(t *testing.T) {
	ip := netipAddr("198.51.100.7:1")
	byOld := bot.NewChallenger(testZoneID, rotKeyOld, 8).Clearance(ip, t0)
	byNew := bot.NewChallenger(testZoneID, rotKeyNew, 8).Clearance(ip, t0)
	for _, c := range []struct {
		name, version, warn string
	}{
		{"unknown major", "1\nchallenge-keys/2 {\"accept\":[\"" + b64(rotKeyNew) + "\"]}", "unsupported version"},
		{"bad json", "1\nchallenge-keys/1 {\"accept\":[\"" + b64(rotKeyNew) + "\"", "malformed"},
		{"too many", "1\nchallenge-keys/1 {\"accept\":[\"" + b64(rotKeyNew) + "\",\"" + b64(rotKeyNew) + "\"]}", "too many keys"},
		{"short key", "1\nchallenge-keys/1 {\"accept\":[\"" + base64.StdEncoding.EncodeToString([]byte("short")) + "\"]}", "accept-only challenge key 1 ignored"},
		{"not base64", "1\nchallenge-keys/1 {\"accept\":[\"!!" + b64(rotKeyNew) + "\"]}", "accept-only challenge key 1 ignored"},
	} {
		p := rotationPolicy(t, b64(rotKeyOld), nil)
		p.Bot.Version = c.version
		te := newTestEnv(t, Options{}, config(p))
		all := strings.Join(te.view.Warnings(), "\n")
		if !strings.Contains(all, c.warn) {
			t.Errorf("%s: warnings %q lack %q", c.name, all, c.warn)
		}
		if strings.Contains(all, b64(rotKeyNew)) || strings.Contains(all, "challenge-keys/") {
			t.Errorf("%s: warning shows the extension: %q", c.name, all)
		}
		if got := clearedStatus(te, byNew); got != http.StatusForbidden {
			t.Errorf("%s: new-key cookie status %d, want 403 (re-challenged)", c.name, got)
		}
		if got := clearedStatus(te, byOld); got != http.StatusOK {
			t.Errorf("%s: sign-key cookie status %d, want 200", c.name, got)
		}
	}
	// An unknown extension line is ignored without a warning.
	p := rotationPolicy(t, b64(rotKeyOld), []string{b64(rotKeyNew)})
	p.Bot.Version = "1\nfuture/3 {}\n" + strings.SplitN(p.Bot.Version, "\n", 2)[1]
	te := newTestEnv(t, Options{}, config(p))
	if w := te.view.Warnings(); len(w) != 0 {
		t.Errorf("unknown extension line: warnings %q", w)
	}
	if got := clearedStatus(te, byNew); got != http.StatusOK {
		t.Errorf("unknown extension line before challenge-keys: accept key not used (%d)", got)
	}
}

// The bad user agent warning, the one place the bot version is printed,
// shows the version name only.
func TestViewWarningsCarryNoKeys(t *testing.T) {
	p := rotationPolicy(t, b64(rotKeyOld), []string{b64(rotKeyNew)})
	p.Bot.BadUserAgents = append(p.Bot.BadUserAgents, "", strings.Repeat("x", 300))
	te := newTestEnv(t, Options{}, config(p))
	all := strings.Join(te.view.Warnings(), "\n")
	if !strings.Contains(all, "bot config 1: 2 bad user agent entries skipped") {
		t.Fatalf("warnings %q", all)
	}
	for _, k := range []string{b64(rotKeyNew), b64(rotKeyOld), "challenge-keys"} {
		if strings.Contains(all, k) {
			t.Errorf("warnings show %q: %q", k, all)
		}
	}
	if v := te.view.zones[testZoneID].scorer.Version(); v != "1" {
		t.Errorf("scorer version %q", v)
	}
}

// Accept keys come from the same signed config as the sign key, so they
// are honoured even when the sign key is unusable and the zone falls back
// to the edge-local key.
func TestViewAcceptKeysWithFallbackSignKey(t *testing.T) {
	ip := netipAddr("198.51.100.7:1")
	byNew := bot.NewChallenger(testZoneID, rotKeyNew, 8).Clearance(ip, t0)
	te := newTestEnv(t, Options{}, config(rotationPolicy(t, "c2hvcnQ=", []string{b64(rotKeyNew)})))
	if !strings.Contains(strings.Join(te.view.Warnings(), "\n"), "challenge_key is not base64") {
		t.Fatalf("warnings %q", te.view.Warnings())
	}
	if got := clearedStatus(te, byNew); got != http.StatusOK {
		t.Errorf("accept-key cookie with a fallback sign key: status %d", got)
	}
	if n := te.view.zones[testZoneID].challenger.AcceptKeys(); n != 1 {
		t.Errorf("%d accept keys, want 1", n)
	}
}
