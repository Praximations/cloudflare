package dnsserver

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"hash"
	"io"
	"log/slog"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

// DNS cookies (RFC 7873).
//
// A client that sends a COOKIE option gets back its client cookie and a
// server cookie bound to its address. When it returns a valid server
// cookie, its source address is proven (a spoofer never sees the reply
// that carries the cookie), so its UDP responses are exempt from RRL.
//
// The server cookie is the platform's own 16-byte format:
//
//	version (1) = 1 | reserved (3) = 0 | timestamp (4, Unix seconds) | hash (8)
//
// hash is the first 8 bytes of HMAC-SHA256(secret, client cookie (8) ||
// client IP (16, IPv4 v4-mapped) || version || reserved || timestamp). The
// secret is 32 random bytes per process, rotated every hour; the previous
// one is still accepted. The format resembles RFC 9018 but is not
// interoperable with it (different hash, secret not shared between
// edges): a resolver that reaches another edge gets a new cookie.
//
// The server never answers BADCOOKIE: an invalid server cookie is treated
// as no cookie (the query is answered, subject to RRL). Only a malformed
// COOKIE option (a bad length, or more than one) is answered FORMERR.
//
// A query for a server cookie (RFC 7873 §5.4: opcode QUERY, no question, a
// COOKIE option) is answered NOERROR with no records but the OPT carrying
// the client cookie and a server cookie (a fresh one for an invalid server
// cookie, where the RFC would answer BADCOOKIE). It is rate-limited in the
// per-prefix error class.

// Cookie timing.
const (
	// CookieSecretRotation is how long a secret signs new server cookies;
	// it is then kept one more rotation to verify them.
	CookieSecretRotation = time.Hour
	// CookieMaxAge and CookieMaxSkew bound a valid server cookie's
	// timestamp to [now-CookieMaxAge, now+CookieMaxSkew].
	CookieMaxAge  = time.Hour
	CookieMaxSkew = 5 * time.Minute
	// CookieRefreshAfter: a valid server cookie older than this is
	// replaced by a fresh one in the response.
	CookieRefreshAfter = 30 * time.Minute

	cookieClientLen   = 8
	cookieServerLen   = 16 // the platform's server cookies
	cookieMinTotalLen = 16 // client cookie + the shortest server cookie (8)
	cookieMaxTotalLen = 40 // client cookie + the longest server cookie (32)
	cookieVersion     = 1
	cookieSecretLen   = 32
	cookieMACInputLen = cookieClientLen + 16 + 8
	// cookieRandRetry spaces attempts to draw a secret after the random
	// source failed.
	cookieRandRetry = time.Minute
)

// CookieOptions configures DNS cookies. The zero value disables them.
type CookieOptions struct {
	// Enabled turns cookies on: responses carry server cookies, and a
	// valid one exempts the client from RRL.
	Enabled bool
	// Now is the clock of the timestamps and of the secret rotation.
	// Default time.Now.
	Now func() time.Time
	// Rand draws the secrets. Default crypto/rand.Reader.
	Rand io.Reader
	// OnResult, if set, is called once per query carrying a COOKIE
	// option, with its result (for labelled metrics). It runs on the query
	// goroutine and must be fast; a panic in it is recovered and counted
	// in Stats.HookPanics.
	OnResult func(CookieResult)
}

// CookieResult classifies the COOKIE option of a query.
type CookieResult uint8

// Cookie results. Every query carrying a COOKIE option has exactly one.
const (
	CookieNone      CookieResult = iota // no COOKIE option
	CookieNew                           // a client cookie alone: a server cookie is issued
	CookieValid                         // a valid server cookie: exempt from RRL
	CookieInvalid                       // a server cookie that fails the check: handled as no cookie, a fresh one is issued
	CookieMalformed                     // a bad length or more than one COOKIE option: FORMERR
)

func (r CookieResult) String() string {
	switch r {
	case CookieNew:
		return "new"
	case CookieValid:
		return "valid"
	case CookieInvalid:
		return "invalid"
	case CookieMalformed:
		return "malformed"
	}
	return "none"
}

// cookieJar issues and verifies server cookies.
type cookieJar struct {
	now      func() time.Time
	rand     io.Reader
	log      *slog.Logger
	sec      atomic.Pointer[cookieSecrets]
	mu       sync.Mutex // serialises rotation
	failures atomic.Uint64
}

// cookieSecrets is an immutable pair of secrets: cur signs, cur and prev
// verify.
type cookieSecrets struct {
	created time.Time // when cur was drawn (shifted on a failed draw, to retry later)
	cur     *cookieKey
	prev    *cookieKey // nil before the first rotation
}

// cookieKey is one secret with a pool of HMAC states keyed with it.
type cookieKey struct {
	secret [cookieSecretLen]byte
	pool   sync.Pool // *cookieMAC
}

// cookieMAC is a reusable HMAC state with its input and output buffers,
// so that computing a cookie hash does not allocate.
type cookieMAC struct {
	h   hash.Hash
	in  [cookieMACInputLen]byte
	out [sha256.Size]byte
}

func newCookieKey(secret [cookieSecretLen]byte) *cookieKey {
	k := &cookieKey{secret: secret}
	k.pool.New = func() any { return &cookieMAC{h: hmac.New(sha256.New, k.secret[:])} }
	return k
}

// sum writes the 8-byte hash of a server cookie whose first 8 bytes are
// head, for client cookie cc and client IP ip, into dst.
func (k *cookieKey) sum(dst *[8]byte, cc *[cookieClientLen]byte, ip *[16]byte, head []byte) {
	m := k.pool.Get().(*cookieMAC)
	n := copy(m.in[:], cc[:])
	n += copy(m.in[n:], ip[:])
	copy(m.in[n:], head[:8])
	m.h.Reset()
	m.h.Write(m.in[:])
	out := m.h.Sum(m.out[:0])
	copy(dst[:], out[:8])
	k.pool.Put(m)
}

// newCookieJar returns the jar o describes, or nil when cookies are
// disabled.
func newCookieJar(o CookieOptions, log *slog.Logger) *cookieJar {
	if !o.Enabled {
		return nil
	}
	j := &cookieJar{now: o.Now, rand: o.Rand, log: log}
	if j.now == nil {
		j.now = time.Now
	}
	if j.rand == nil {
		j.rand = rand.Reader
	}
	j.secrets(j.now()) // draw the first secret now rather than on the first query
	return j
}

// secrets returns the secrets to use at now, rotating them when the
// current one is CookieSecretRotation old. It returns nil only when no
// secret could ever be drawn (the random source keeps failing).
func (j *cookieJar) secrets(now time.Time) *cookieSecrets {
	s := j.sec.Load()
	if s != nil && now.Sub(s.created) < CookieSecretRotation {
		return s
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	s = j.sec.Load()
	if s != nil && now.Sub(s.created) < CookieSecretRotation {
		return s
	}
	var next [cookieSecretLen]byte
	if _, err := io.ReadFull(j.rand, next[:]); err != nil {
		if n := j.failures.Add(1); n&(n-1) == 0 {
			j.log.Error("dnsserver: cannot draw a DNS cookie secret; keeping the current one", "err", err, "failures", n)
		}
		if s == nil {
			// No secret at all: cookies are not issued; try again later.
			j.sec.Store(&cookieSecrets{created: now.Add(cookieRandRetry - CookieSecretRotation)})
			return nil
		}
		// Keep the current secrets and retry in cookieRandRetry.
		j.sec.Store(&cookieSecrets{created: now.Add(cookieRandRetry - CookieSecretRotation), cur: s.cur, prev: s.prev})
		return s
	}
	ns := &cookieSecrets{created: now, cur: newCookieKey(next)}
	if s != nil {
		ns.prev = s.cur
	}
	j.sec.Store(ns)
	return ns
}

// cookieIn is the COOKIE option of a query and what the server decided
// about it.
type cookieIn struct {
	result CookieResult
	client [cookieClientLen]byte
	server [cookieServerLen]byte // the received server cookie when valid
	ts     int64                 // its timestamp (Unix seconds) when valid
}

// parseCookie extracts the COOKIE option of opt, decoding it into buf; n
// is the number of bytes decoded. It never fails: a bad option yields
// CookieMalformed.
func parseCookie(opt *dns.OPT, buf *[cookieMaxTotalLen]byte) (c cookieIn, n int) {
	var found *dns.EDNS0_COOKIE
	for _, o := range opt.Option {
		ck, ok := o.(*dns.EDNS0_COOKIE)
		if !ok {
			continue
		}
		if found != nil {
			c.result = CookieMalformed // RFC 7873 §5.2: at most one COOKIE option
			return c, 0
		}
		found = ck
	}
	if found == nil {
		return c, 0
	}
	n, ok := decodeHex(buf[:], found.Cookie)
	if !ok || (n != cookieClientLen && (n < cookieMinTotalLen || n > cookieMaxTotalLen)) {
		c.result = CookieMalformed
		return c, 0
	}
	copy(c.client[:], buf[:cookieClientLen])
	if n == cookieClientLen {
		c.result = CookieNew
		return c, n
	}
	c.result = CookieInvalid // until verified
	return c, n
}

// decodeHex decodes the hex string s into dst without allocating. It
// fails when s is not hex or does not fit.
func decodeHex(dst []byte, s string) (int, bool) {
	if len(s)%2 != 0 || len(s)/2 > len(dst) {
		return 0, false
	}
	for i := 0; i < len(s); i += 2 {
		hi, ok1 := fromHexChar(s[i])
		lo, ok2 := fromHexChar(s[i+1])
		if !ok1 || !ok2 {
			return 0, false
		}
		dst[i/2] = hi<<4 | lo
	}
	return len(s) / 2, true
}

func fromHexChar(c byte) (byte, bool) {
	switch {
	case '0' <= c && c <= '9':
		return c - '0', true
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10, true
	case 'A' <= c && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// cookieIP is the client address as hashed into a server cookie: 16 bytes,
// IPv4 v4-mapped; all zero when the address is unknown.
func cookieIP(a netip.Addr) [16]byte {
	if !a.IsValid() {
		return [16]byte{}
	}
	return a.Unmap().As16()
}

// verify checks a received server cookie sc for client cookie cc from ip
// at now (Unix seconds) and returns its timestamp. Only the platform's
// 16-byte, version-1 cookies can be valid; the hash is compared with
// hmac.Equal under the current and the previous secret.
func (s *cookieSecrets) verify(cc *[cookieClientLen]byte, ip *[16]byte, sc []byte, now int64) (int64, bool) {
	if s == nil || s.cur == nil || len(sc) != cookieServerLen || sc[0] != cookieVersion || sc[1]|sc[2]|sc[3] != 0 {
		return 0, false
	}
	ts := int64(binary.BigEndian.Uint32(sc[4:8]))
	if ts < now-int64(CookieMaxAge/time.Second) || ts > now+int64(CookieMaxSkew/time.Second) {
		return 0, false
	}
	var mac [8]byte
	for _, k := range [2]*cookieKey{s.cur, s.prev} {
		if k == nil {
			continue
		}
		k.sum(&mac, cc, ip, sc[:8])
		if hmac.Equal(mac[:], sc[8:16]) {
			return ts, true
		}
	}
	return 0, false
}

// issue returns a fresh server cookie for client cookie cc from ip,
// stamped now (Unix seconds), signed with the current secret.
func (s *cookieSecrets) issue(cc *[cookieClientLen]byte, ip *[16]byte, now int64) [cookieServerLen]byte {
	var sc [cookieServerLen]byte
	sc[0] = cookieVersion
	binary.BigEndian.PutUint32(sc[4:8], uint32(now))
	var mac [8]byte
	s.cur.sum(&mac, cc, ip, sc[:8])
	copy(sc[8:], mac[:])
	return sc
}

// inspect reads the COOKIE option of r, sent from client, and verifies its
// server cookie. r's OPT must be the only one (callers check).
func (j *cookieJar) inspect(opt *dns.OPT, client netip.Addr) cookieIn {
	var buf [cookieMaxTotalLen]byte
	c, n := parseCookie(opt, &buf)
	if c.result != CookieInvalid {
		return c
	}
	sc := buf[cookieClientLen:n]
	now := j.now()
	ip := cookieIP(client)
	if ts, ok := j.secrets(now).verify(&c.client, &ip, sc, now.Unix()); ok {
		c.result, c.ts = CookieValid, ts
		copy(c.server[:], sc)
	}
	return c
}

// attach adds the client cookie and a server cookie to resp's OPT: the
// received one when valid and younger than CookieRefreshAfter, else a
// fresh one. It does nothing, and returns false, when resp has no OPT or
// no secret is available.
func (j *cookieJar) attach(resp *dns.Msg, c *cookieIn, client netip.Addr) bool {
	ropt := resp.IsEdns0()
	if ropt == nil {
		return false
	}
	now := j.now()
	sc := c.server
	if c.result != CookieValid || now.Unix()-c.ts > int64(CookieRefreshAfter/time.Second) {
		s := j.secrets(now)
		if s == nil || s.cur == nil {
			return false
		}
		ip := cookieIP(client)
		sc = s.issue(&c.client, &ip, now.Unix())
	}
	var raw [cookieClientLen + cookieServerLen]byte
	copy(raw[:], c.client[:])
	copy(raw[cookieClientLen:], sc[:])
	ropt.Option = append(ropt.Option, &dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: hex.EncodeToString(raw[:])})
	return true
}

// acceptCookieQuery is the dns.MsgAcceptFunc of a Server with cookies on:
// miekg's default, which answers FORMERR to any query whose QDCOUNT is not
// 1 before the handler runs, extended for RFC 7873 §5.4. A QUERY with no
// question, no answer or authority records and one or two additional
// records (an OPT with a COOKIE option, and perhaps a TSIG) reaches
// ServeDNS, which answers it NOERROR with a server cookie when it carries a
// well-formed COOKIE option, and FORMERR otherwise.
func acceptCookieQuery(dh dns.Header) dns.MsgAcceptAction {
	const qr = 1 << 15
	opcode := int(dh.Bits>>11) & 0xF
	if dh.Bits&qr == 0 && opcode == dns.OpcodeQuery && dh.Qdcount == 0 && dh.Ancount == 0 && dh.Nscount == 0 &&
		dh.Arcount >= 1 && dh.Arcount <= 2 {
		return dns.MsgAccept
	}
	return dns.DefaultMsgAcceptFunc(dh)
}
