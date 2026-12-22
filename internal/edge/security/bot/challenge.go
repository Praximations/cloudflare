package bot

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// Challenge protocol constants.
const (
	// CookieName is the clearance cookie.
	CookieName = "__edge_clearance"
	// VerifyPath is where the interstitial posts a solved challenge.
	VerifyPath = "/.well-known/edge-challenge/verify"
	// DefaultDifficulty is the number of leading zero bits a solution's
	// hash must have (about 65k hashes on average).
	DefaultDifficulty = 16
	// MaxDifficulty bounds the configurable difficulty.
	MaxDifficulty = 28
	// ClearanceTTL is the lifetime of a clearance cookie. The control plane
	// retires a rotated platform secret's keys only after it (and
	// ChallengeTTL) passed, so both are defined in edgeconfig.
	ClearanceTTL = edgeconfig.ChallengeClearanceTTL
	// ChallengeTTL is how long an issued challenge can be solved.
	ChallengeTTL = edgeconfig.ChallengeSolveTTL
	// MaxAcceptKeys bounds a Challenger's accept-only keys.
	MaxAcceptKeys = edgeconfig.MaxChallengeAcceptKeys
	// MinKeyLen is the shortest accepted challenge key (bytes).
	MinKeyLen = 16
	// Form fields posted to VerifyPath.
	FieldExpires = "exp"
	FieldSalt    = "salt"
	FieldNonce   = "n"
	FieldURL     = "url"

	clockSkew      = time.Minute
	saltLen        = 16
	maxNonceLen    = 20
	maxCookieLen   = 128
	maxCookiesSeen = 4
	cookieVersion  = 1
	cookieBodyLen  = 1 + 8 + 1 + 16 // version, expiry, prefix bits, prefix address
	cookieLen      = cookieBodyLen + sha256.Size
	// MaxReturnURLLen bounds the URL a solved challenge redirects to.
	MaxReturnURLLen = 8192
)

// Verification errors.
var (
	ErrInvalid          = errors.New("bot: invalid challenge response")
	ErrExpired          = errors.New("bot: challenge expired")
	ErrInsufficientWork = errors.New("bot: proof of work does not meet the difficulty")
)

// Challenger issues and verifies the proof-of-work challenges and clearance
// cookies of one zone. It is stateless: a challenge is an HMAC over the zone,
// the visitor's address prefix, an expiry and a random salt, and a clearance
// cookie carries its own expiry, prefix and HMAC, so any edge sharing the
// zone's key accepts them. Safe for concurrent use.
//
// During a platform secret rotation a zone also has accept-only keys
// (edgeconfig.BotConfig.ChallengeAccept): challenges and cookies are always
// issued with the sign key, and verified with the sign key and then with
// each accept key, so a visitor cleared by an edge that signs with the other
// key of the rotation stays cleared.
type Challenger struct {
	zone       string
	key        []byte   // signs and verifies
	accept     [][]byte // verify only
	difficulty int
}

// NewChallenger returns a Challenger for zoneID signing with key. Difficulty
// outside 1..MaxDifficulty selects DefaultDifficulty.
func NewChallenger(zoneID string, key []byte, difficulty int) *Challenger {
	return NewChallengerKeys(zoneID, key, nil, difficulty)
}

// NewChallengerKeys returns a Challenger for zoneID that signs with sign and
// also accepts challenge answers and clearance cookies made with the accept
// keys. At most MaxAcceptKeys accept keys are used (the rest are dropped);
// empty ones are skipped. The keys are copied. Difficulty outside
// 1..MaxDifficulty selects DefaultDifficulty.
func NewChallengerKeys(zoneID string, sign []byte, accept [][]byte, difficulty int) *Challenger {
	if difficulty < 1 || difficulty > MaxDifficulty {
		difficulty = DefaultDifficulty
	}
	c := &Challenger{zone: zoneID, key: append([]byte(nil), sign...), difficulty: difficulty}
	for _, k := range accept {
		if len(k) == 0 || len(c.accept) >= MaxAcceptKeys {
			continue
		}
		c.accept = append(c.accept, append([]byte(nil), k...))
	}
	return c
}

// AcceptKeys returns the number of accept-only keys.
func (c *Challenger) AcceptKeys() int { return len(c.accept) }

// Difficulty returns the number of leading zero bits a solution needs.
func (c *Challenger) Difficulty() int { return c.difficulty }

// ClientPrefix is the address prefix challenges and clearances are bound
// to: the /24 of an IPv4 address, the /64 of an IPv6 address. It returns
// the zero Prefix for an invalid address.
func ClientPrefix(ip netip.Addr) netip.Prefix {
	if !ip.IsValid() {
		return netip.Prefix{}
	}
	ip = ip.Unmap().WithZone("")
	bits := 64
	if ip.Is4() {
		bits = 24
	}
	p, err := ip.Prefix(bits)
	if err != nil {
		return netip.Prefix{}
	}
	return p
}

// Challenge is an issued challenge, rendered into the interstitial.
type Challenge struct {
	Expires    int64  // unix seconds
	Salt       string // hex
	Value      string // hex; the solver hashes Value + decimal nonce
	Difficulty int
}

// Issue returns a challenge for a visitor at ip, valid for ChallengeTTL.
// salt diversifies challenges issued in the same second.
func (c *Challenger) Issue(ip netip.Addr, now time.Time, salt [saltLen]byte) Challenge {
	exp := now.Add(ChallengeTTL).Unix()
	s := hex.EncodeToString(salt[:])
	return Challenge{Expires: exp, Salt: s, Value: c.value(ClientPrefix(ip), exp, s), Difficulty: c.difficulty}
}

func (c *Challenger) value(p netip.Prefix, exp int64, salt string) string {
	return c.valueKey(c.key, p, exp, salt)
}

func (c *Challenger) valueKey(key []byte, p netip.Prefix, exp int64, salt string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte("edge-challenge-v1\x00"))
	m.Write([]byte(c.zone))
	m.Write([]byte{0})
	m.Write([]byte(p.String()))
	m.Write([]byte{0})
	m.Write([]byte(strconv.FormatInt(exp, 10)))
	m.Write([]byte{0})
	m.Write([]byte(salt))
	return hex.EncodeToString(m.Sum(nil))
}

// Verify checks a solved challenge posted by a visitor at ip: the expiry
// (not passed, not too far ahead), the salt syntax, the HMAC binding to this
// zone and the visitor's prefix, and the proof of work. The work is checked
// against the challenge value under the sign key and then under each accept
// key: a visitor sees only the value under the key that issued the
// challenge, so the work it must do is unchanged, while a guess posted
// without work passes with (1 + accept keys) times 2^-difficulty.
func (c *Challenger) Verify(ip netip.Addr, now time.Time, expires, salt, nonce string) error {
	p := ClientPrefix(ip)
	if !p.IsValid() {
		return ErrInvalid
	}
	exp, err := strconv.ParseInt(expires, 10, 64)
	if err != nil || len(expires) > 20 {
		return ErrInvalid
	}
	nowS := now.Unix()
	if exp < nowS {
		return ErrExpired
	}
	if exp > now.Add(ChallengeTTL+clockSkew).Unix() {
		return ErrInvalid
	}
	if len(salt) != 2*saltLen || !isLowerHex(salt) {
		return ErrInvalid
	}
	if nonce == "" || len(nonce) > maxNonceLen || !isDigits(nonce) {
		return ErrInvalid
	}
	if LeadingZeroBits(PowHash(c.value(p, exp, salt), nonce)) >= c.difficulty {
		return nil
	}
	for _, k := range c.accept {
		if LeadingZeroBits(PowHash(c.valueKey(k, p, exp, salt), nonce)) >= c.difficulty {
			return nil
		}
	}
	return ErrInsufficientWork
}

// PowHash is the proof-of-work hash: SHA-256 over the challenge value
// followed by the decimal nonce (both ASCII).
func PowHash(value, nonce string) []byte {
	h := sha256.New()
	h.Write([]byte(value))
	h.Write([]byte(nonce))
	return h.Sum(nil)
}

// LeadingZeroBits counts the leading zero bits of b.
func LeadingZeroBits(b []byte) int {
	n := 0
	for _, x := range b {
		if x == 0 {
			n += 8
			continue
		}
		for m := byte(0x80); m != 0 && x&m == 0; m >>= 1 {
			n++
		}
		break
	}
	return n
}

// Solve finds a nonce for challenge value with the given difficulty, trying
// at most maxIter nonces. It is the reference solver (the interstitial's
// script does the same) and is used by tests.
func Solve(value string, difficulty int, maxIter uint64) (string, bool) {
	for n := uint64(0); n < maxIter; n++ {
		s := strconv.FormatUint(n, 10)
		if LeadingZeroBits(PowHash(value, s)) >= difficulty {
			return s, true
		}
	}
	return "", false
}

// Clearance returns a clearance cookie value for a visitor at ip, valid
// for ClearanceTTL from now.
func (c *Challenger) Clearance(ip netip.Addr, now time.Time) string {
	p := ClientPrefix(ip)
	var b [cookieLen]byte
	b[0] = cookieVersion
	binary.BigEndian.PutUint64(b[1:9], uint64(now.Add(ClearanceTTL).Unix()))
	b[9] = byte(p.Bits())
	a := p.Addr().As16()
	copy(b[10:26], a[:])
	copy(b[cookieBodyLen:], c.cookieMAC(b[:cookieBodyLen]))
	return base64.RawURLEncoding.EncodeToString(b[:])
}

// ClearanceCookie returns the Set-Cookie value for a visitor at ip: host
// only, Path=/, HttpOnly, SameSite=Lax, Secure when the request arrived
// over TLS, expiring with the clearance.
func (c *Challenger) ClearanceCookie(ip netip.Addr, now time.Time, secure bool) *http.Cookie {
	return &http.Cookie{
		Name:     CookieName,
		Value:    c.Clearance(ip, now),
		Path:     "/",
		MaxAge:   int(ClearanceTTL / time.Second),
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	}
}

func (c *Challenger) cookieMAC(body []byte) []byte { return c.cookieMACKey(c.key, body) }

func (c *Challenger) cookieMACKey(key, body []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte("edge-clearance-v1\x00"))
	m.Write([]byte(c.zone))
	m.Write([]byte{0})
	m.Write(body)
	return m.Sum(nil)
}

// Cleared reports whether value is a clearance cookie this zone issued to
// the address prefix of ip that has not expired, signed with the sign key
// or an accept key. The checks that need no key (version, length, expiry,
// prefix) run first, so a cookie failing them costs no MAC.
func (c *Challenger) Cleared(value string, ip netip.Addr, now time.Time) bool {
	p := ClientPrefix(ip)
	if !p.IsValid() || len(value) == 0 || len(value) > maxCookieLen {
		return false
	}
	b, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(b) != cookieLen || b[0] != cookieVersion {
		return false
	}
	exp := int64(binary.BigEndian.Uint64(b[1:9]))
	nowS := now.Unix()
	if exp <= nowS || exp > now.Add(ClearanceTTL+clockSkew).Unix() {
		return false
	}
	a := p.Addr().As16()
	if int(b[9]) != p.Bits() || string(b[10:26]) != string(a[:]) {
		return false
	}
	body, mac := b[:cookieBodyLen], b[cookieBodyLen:]
	if hmac.Equal(mac, c.cookieMACKey(c.key, body)) {
		return true
	}
	for _, k := range c.accept {
		if hmac.Equal(mac, c.cookieMACKey(k, body)) {
			return true
		}
	}
	return false
}

// ClearedRequest reports whether r carries a valid clearance cookie for a
// visitor at ip. At most a few cookies named CookieName are examined.
func (c *Challenger) ClearedRequest(r *http.Request, ip netip.Addr, now time.Time) bool {
	seen := 0
	for _, ck := range r.CookiesNamed(CookieName) {
		if seen++; seen > maxCookiesSeen {
			break
		}
		if c.Cleared(ck.Value, ip, now) {
			return true
		}
	}
	return false
}

// SafeReturnURL validates the URL a solved challenge redirects to: a path
// on the same host ("/..."), not scheme-relative ("//" or "/\"), without
// control characters, at most MaxReturnURLLen bytes.
func SafeReturnURL(s string) (string, bool) {
	if s == "" || len(s) > MaxReturnURLLen || s[0] != '/' {
		return "", false
	}
	if len(s) > 1 && (s[1] == '/' || s[1] == '\\') {
		return "", false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < 0x20 || c == 0x7f || c == '\\' {
			return "", false
		}
	}
	return s, true
}

func isDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isLowerHex(s string) bool {
	return strings.Trim(s, "0123456789abcdef") == ""
}
