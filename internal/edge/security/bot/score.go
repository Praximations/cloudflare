// Package bot produces the bot-management signals of the edge policy
// pipeline (contract C7) and serves the challenge interstitial.
//
//   - bot.score: a heuristic score from 1 (almost certainly automated) to
//     99 (almost certainly a human with a browser), computed by Scorer from
//     the request alone. It is unknown when the zone has no BotConfig.
//   - bot.verified: known good bots. Verification (reverse DNS or signed
//     requests) is not implemented, so the signal is always false.
//   - bot.cleared: the visitor holds a valid clearance cookie, obtained by
//     solving a proof-of-work challenge (see Challenger).
//
// The module only signals; rules decide what to do with the signals. It
// never makes network calls and never fails a request: anything it cannot
// determine is reported as unknown.
package bot

import (
	"net/http"
	"strings"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// Score bounds.
const (
	MinScore = 1
	MaxScore = 99
)

// Limits on the configured bad user agents.
const (
	maxBadUserAgents = 1000
	maxBadUALen      = 256
	maxUAScan        = 2048 // bytes of the User-Agent examined
)

// Scorer computes bot.score with cheap, deterministic heuristics:
//
//   - a User-Agent containing a configured bad substring scores 1;
//   - an empty User-Agent scores 5;
//   - a User-Agent that does not claim to be a browser ("Mozilla/...")
//     starts at 30 (scripts, SDKs, monitoring);
//   - a browser-like User-Agent starts at 90 and loses points for what real
//     browsers always send: Accept (-30), Accept-Language (-25),
//     Accept-Encoding (-15), and for HTTP/1.0 (-30);
//   - a non-browser User-Agent over HTTP/1.0 loses another 10.
//
// The result is clamped to 1..99. Header order is not used: net/http does
// not preserve it.
type Scorer struct {
	version string
	bad     []string
}

// NewScorer builds a Scorer from cfg. A nil cfg returns nil (scoring off;
// Score then reports unknown). Bad user agents are lowercased; empty and
// oversized entries are skipped, and at most 1000 are used. dropped is the
// number of entries skipped.
func NewScorer(cfg *edgeconfig.BotConfig) (s *Scorer, dropped int) {
	if cfg == nil {
		return nil, 0
	}
	s = &Scorer{version: cfg.VersionName()} // never the extension lines: they carry keys
	for _, b := range cfg.BadUserAgents {
		b = strings.ToLower(strings.TrimSpace(b))
		if b == "" || len(b) > maxBadUALen || len(s.bad) >= maxBadUserAgents {
			dropped++
			continue
		}
		s.bad = append(s.bad, b)
	}
	return s, dropped
}

// Version returns the BotConfig version the scorer was built from, without
// its extension lines (edgeconfig.BotConfig.VersionName).
func (s *Scorer) Version() string {
	if s == nil {
		return ""
	}
	return s.version
}

// Score returns the bot score of r, and false when scoring is off (s nil).
func (s *Scorer) Score(r *http.Request) (int, bool) {
	if s == nil || r == nil {
		return 0, false
	}
	ua := strings.Join(r.Header.Values("User-Agent"), ", ")
	if len(ua) > maxUAScan {
		ua = ua[:maxUAScan]
	}
	lua := strings.ToLower(ua)
	for _, b := range s.bad {
		if strings.Contains(lua, b) {
			return MinScore, true
		}
	}
	if strings.TrimSpace(ua) == "" {
		return 5, true
	}
	http10 := r.ProtoMajor == 1 && r.ProtoMinor == 0
	if !strings.HasPrefix(lua, "mozilla/") {
		score := 30
		if http10 {
			score -= 10
		}
		return clamp(score), true
	}
	score := 90
	if len(r.Header.Values("Accept")) == 0 {
		score -= 30
	}
	if len(r.Header.Values("Accept-Language")) == 0 {
		score -= 25
	}
	if len(r.Header.Values("Accept-Encoding")) == 0 {
		score -= 15
	}
	if http10 {
		score -= 30
	}
	return clamp(score), true
}

func clamp(n int) int {
	return min(MaxScore, max(MinScore, n))
}
