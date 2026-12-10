package security

import (
	"encoding/base64"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/Praximations/cloudflare/internal/edge/reqctx"
	"github.com/Praximations/cloudflare/internal/edge/security/bot"
	"github.com/Praximations/cloudflare/internal/edge/security/ratelimit"
)

// Response headers.
const (
	// HeaderRuleID names the rule responsible for an edge-generated block,
	// challenge or rate-limit response.
	HeaderRuleID       = "Edge-Rule-ID"
	headerEdgeError    = "X-Edge-Error"
	headerEdgeReqID    = "X-Edge-Request-ID"
	maxVerifyBodyBytes = 4096
)

// writeEdgeError writes an edge-generated text response in the proxy's
// format, with X-Edge-Error and, when a rule is responsible, Edge-Rule-ID.
func (v *View) writeEdgeError(st *reqState, w http.ResponseWriter, r *http.Request, status int, code, ruleID string) {
	body := strconv.Itoa(status) + " " + http.StatusText(status) + "\nrequest id: " + st.info.ID + "\n"
	if ruleID != "" {
		body += "rule: " + ruleID + "\n"
	}
	v.writeResponse(st, w, r, status, code, ruleID, "text/plain; charset=utf-8", []byte(body), nil)
}

func (v *View) writeResponse(st *reqState, w http.ResponseWriter, r *http.Request, status int, code, ruleID, contentType string, body []byte, extra func(http.Header)) {
	st.wrote = true
	st.info.EdgeError = code
	h := w.Header()
	h.Set("Content-Type", contentType)
	h.Set("Content-Length", strconv.Itoa(len(body)))
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	h.Set(headerEdgeError, code)
	if st.info.ID != "" {
		h.Set(headerEdgeReqID, st.info.ID)
	}
	if ruleID != "" {
		h.Set(HeaderRuleID, ruleID)
	}
	if extra != nil {
		extra(h)
	}
	start := v.rt.cpu.clock()
	if st.env != nil {
		// The phase ends with this answer: its evaluation slot is not
		// held while writing to the client.
		st.env.releaseSlot()
	}
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
	if st.env != nil {
		st.env.io += time.Duration(v.rt.cpu.clock() - start)
	}
}

func (v *View) writeBlock(st *reqState, w http.ResponseWriter, r *http.Request, status int, ruleID string) {
	v.writeEdgeError(st, w, r, status, reqctx.ErrBlocked, ruleID)
}

func (v *View) writeRateLimited(st *reqState, w http.ResponseWriter, r *http.Request, ruleID string, retry time.Duration) {
	secs := strconv.FormatInt(ratelimit.RetryAfterSeconds(retry), 10)
	body := "429 Too Many Requests\nrequest id: " + st.info.ID + "\nrule: " + ruleID + "\nretry after: " + secs + "s\n"
	v.writeResponse(st, w, r, http.StatusTooManyRequests, reqctx.ErrRateLimited, ruleID, "text/plain; charset=utf-8", []byte(body),
		func(h http.Header) { h.Set("Retry-After", secs) })
}

// writeChallenge serves the proof-of-work interstitial (403). Its script
// runs under a CSP nonce drawn from Options.Rand.
func (v *View) writeChallenge(st *reqState, w http.ResponseWriter, r *http.Request, ruleID, code string) {
	var salt [16]byte
	v.rt.random(salt[:])
	var nb [16]byte
	v.rt.random(nb[:])
	nonce := base64.RawStdEncoding.EncodeToString(nb[:])
	ch := st.zone.challenger.Issue(st.env.clientIP(), v.rt.now(), salt)
	ret := "/"
	if r.URL != nil {
		ret = r.URL.RequestURI()
	}
	page := bot.Page(ch, ret, nonce, st.info.ID)
	v.writeResponse(st, w, r, http.StatusForbidden, code, ruleID, "text/html; charset=utf-8", page, func(h http.Header) {
		h.Set("Content-Security-Policy", bot.CSP(nonce))
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "same-origin")
	})
}

// HandleChallenge serves POST /.well-known/edge-challenge/verify for zones
// with rules: it verifies a solved challenge (stateless: HMAC binding to
// the zone and the visitor's address prefix, expiry, proof of work) and
// answers 303 to the original URL with a clearance cookie. It reports
// whether it handled the request (false for other paths and zones without
// rules). Security calls it itself; it is exported for composition roots
// that want to mount the endpoint ahead of other stages.
func (v *View) HandleChallenge(w http.ResponseWriter, r *http.Request) bool {
	if r.URL == nil || r.URL.Path != bot.VerifyPath {
		return false
	}
	info := reqctx.From(r.Context())
	z := v.zones[info.ZoneID]
	if z == nil || !z.hasPolicy {
		return false
	}
	st := &reqState{view: v, zone: z, info: info, env: newEnv(v, z, info, r)}
	defer func() {
		if p := recover(); p != nil {
			n := v.countPanic()
			if logEvery(n) {
				v.rt.log.Error("panic verifying a challenge; recovered", "zone", z.name, "request_id", info.ID,
					"panic", fmt.Sprint(p), "stack", string(debug.Stack()))
			}
			if !st.wrote {
				v.writeEdgeError(st, w, r, http.StatusServiceUnavailable, reqctx.ErrPolicyUnavailable, "")
			}
		}
	}()
	if r.Method != http.MethodPost {
		v.writeResponse(st, w, r, http.StatusMethodNotAllowed, reqctx.ErrChallenged, "", "text/plain; charset=utf-8",
			[]byte("405 Method Not Allowed\n"), func(h http.Header) { h.Set("Allow", http.MethodPost) })
		return true
	}
	if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt != "application/x-www-form-urlencoded" {
		v.writeEdgeError(st, w, r, http.StatusUnsupportedMediaType, reqctx.ErrChallenged, "")
		return true
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxVerifyBodyBytes+1))
	if err != nil || len(body) > maxVerifyBodyBytes {
		v.writeEdgeError(st, w, r, http.StatusBadRequest, reqctx.ErrChallenged, "")
		return true
	}
	form, err := parseForm(string(body))
	if err != nil {
		v.writeEdgeError(st, w, r, http.StatusBadRequest, reqctx.ErrChallenged, "")
		return true
	}
	ip := st.env.clientIP()
	now := v.rt.now()
	if err := z.challenger.Verify(ip, now, form[bot.FieldExpires], form[bot.FieldSalt], form[bot.FieldNonce]); err != nil {
		st.trace("challenge verification failed: %v", err)
		v.writeEdgeError(st, w, r, http.StatusForbidden, reqctx.ErrChallenged, "")
		return true
	}
	v.rt.stats.solved.Add(1)
	target, ok := bot.SafeReturnURL(form[bot.FieldURL])
	if !ok {
		target = "/"
	}
	st.trace("challenge solved; clearance issued")
	st.wrote = true
	http.SetCookie(w, z.challenger.ClearanceCookie(ip, now, st.env.isTLS()))
	h := w.Header()
	h.Set("Location", target)
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Length", "0")
	if info.ID != "" {
		h.Set(headerEdgeReqID, info.ID)
	}
	w.WriteHeader(http.StatusSeeOther)
	return true
}

// parseForm decodes an application/x-www-form-urlencoded body, keeping the
// first value of each field. Errors on malformed escapes.
func parseForm(s string) (map[string]string, error) {
	out := map[string]string{}
	for s != "" {
		var pair string
		pair, s, _ = strings.Cut(s, "&")
		if pair == "" {
			continue
		}
		k, val, _ := strings.Cut(pair, "=")
		k, err := url.QueryUnescape(k)
		if err != nil {
			return nil, err
		}
		val, err = url.QueryUnescape(val)
		if err != nil {
			return nil, err
		}
		if _, dup := out[k]; !dup {
			out[k] = val
		}
	}
	return out, nil
}
