package tunnel

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"sync"
	"time"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// How a connection authenticated (Options.OnAuth, AuthCounts).
const (
	AuthSecret         = "secret"          // the tunnel's current secret
	AuthSecretPrevious = "secret_previous" // the one before the last rotation, in its grace
	AuthKey            = "key"             // a registered key
)

// AuthMethods returns every method, in a fixed order.
func AuthMethods() []string { return []string{AuthSecret, AuthSecretPrevious, AuthKey} }

// Why a hello is refused (Options.OnAuthFailure). The connector is told
// less: see refusals.
const (
	FailMalformed        = "malformed"          // the hello breaks the protocol
	FailALPN             = "alpn"               // no tunnel protocol negotiated
	FailVersion          = "version"            // hello version not of the negotiated protocol
	FailUnknownTunnel    = "unknown_tunnel"     // not in this edge's config (or ignored there)
	FailBadSecret        = "bad_secret"         // neither the current nor the previous secret
	FailPreviousExpired  = "previous_expired"   // the previous secret, after its grace
	FailSecretNotAllowed = "secret_not_allowed" // a secret on a tunnel in mode key
	FailKeyNotAllowed    = "key_not_allowed"    // a key on a tunnel in mode secret
	FailUnknownKey       = "unknown_key"        // no such key (of that algorithm) on the tunnel
	FailBadSignature     = "bad_signature"      // the signature is not the key's for this connection and hello
	FailNoExporter       = "no_exporter"        // the TLS connection has no keying material to sign
	FailTooMany          = "too_many"           // MaxConnsPerTunnel reached
	FailShuttingDown     = "shutting_down"
)

// refusal is what a refused connector is answered, and the detail logged.
type refusal struct{ wire, detail string }

// refusals maps every failure reason. The answers are deliberately coarse:
// an unknown tunnel, a wrong credential and one the tunnel does not accept
// look the same on the wire.
var refusals = map[string]refusal{
	FailMalformed:        {rejMalformed, "malformed hello"},
	FailALPN:             {rejALPN, "alpn not negotiated"},
	FailVersion:          {rejVersion, "unsupported protocol version"},
	FailUnknownTunnel:    {rejAuth, "unknown tunnel"},
	FailBadSecret:        {rejAuth, "bad secret"},
	FailPreviousExpired:  {rejAuth, "previous secret expired"},
	FailSecretNotAllowed: {rejAuth, "the tunnel accepts keys only"},
	FailKeyNotAllowed:    {rejAuth, "the tunnel accepts its secret only"},
	FailUnknownKey:       {rejAuth, "unknown key"},
	FailBadSignature:     {rejAuth, "bad signature"},
	FailNoExporter:       {rejAuth, "the tls connection has no exporter"},
	FailTooMany:          {rejTooMany, "connection limit reached"},
	FailShuttingDown:     {rejShuttingDown, "registry closed"},
}

// AuthFailureReasons returns every reason given to Options.OnAuthFailure,
// in a fixed order: a metric label built from them stays within this set.
func AuthFailureReasons() []string {
	return []string{
		FailMalformed, FailALPN, FailVersion, FailUnknownTunnel, FailBadSecret, FailPreviousExpired,
		FailSecretNotAllowed, FailKeyNotAllowed, FailUnknownKey, FailBadSignature, FailNoExporter,
		FailTooMany, FailShuttingDown,
	}
}

// AuthCounts counts live connections by what they authenticated with, as
// the current config sees it: a rotation with a grace turns connections on
// the secret into SecretPrevious ones without touching them.
type AuthCounts struct{ Secret, SecretPrevious, Key int }

func (c *AuthCounts) add(method string, n int) {
	switch method {
	case AuthSecret:
		c.Secret += n
	case AuthSecretPrevious:
		c.SecretPrevious += n
	case AuthKey:
		c.Key += n
	}
}

// graceSkew is how long after the end of a rotation's grace an edge still
// accepts the previous secret: an edge whose clock is up to this much ahead
// does not cut a connector off before the time the operator was told. (The
// same allowance as for challenge tokens.)
const graceSkew = time.Minute

// ---- the current config's view ----------------------------------------------------

// tunnelAuth is how one tunnel authenticates. It is immutable; every Update
// makes the current ones.
type tunnelAuth struct {
	src       edgeconfig.Tunnel // what it was made of
	mode      string            // an edgeconfig.TunnelAuth* mode
	secret    [sha256.Size]byte
	prev      [sha256.Size]byte
	hasPrev   bool
	prevUntil time.Time // the end of the grace, graceSkew not included
	keys      map[string]tunnelKey
}

type tunnelKey struct {
	pub edgeconfig.TrustedKey
	sum [sha256.Size]byte // of the config's SPKI
}

// credential is what a connection authenticated with. It never changes;
// whether it is (still) good is up to check.
type credential struct {
	digest [sha256.Size]byte // of the secret, when keyID is ""
	keyID  string
	keySum [sha256.Size]byte // tunnelKey.sum of the key that verified the hello
}

// noTunnel stands in for a tunnel this edge does not know, so that refusing
// costs the same as for one it knows.
var noTunnel tunnelAuth

// check is the one rule for whether credential c opens the tunnel at now.
// The hello, the registration after it, every Update and every ping tick of
// a live connection ask it. a is nil for a tunnel that is not in the config.
// It returns the method, or why not.
func (a *tunnelAuth) check(c credential, now time.Time) (method, reason string) {
	known := a != nil
	if !known {
		a = &noTunnel
	}
	if c.keyID != "" {
		k, ok := a.keys[c.keyID]
		switch {
		case !known:
			return "", FailUnknownTunnel
		case a.mode != edgeconfig.TunnelAuthSecretOrKey && a.mode != edgeconfig.TunnelAuthKey:
			return "", FailKeyNotAllowed
		case !ok || k.sum != c.keySum:
			return "", FailUnknownKey
		}
		return AuthKey, ""
	}
	// Both comparisons always run, in constant time.
	current := subtle.ConstantTimeCompare(c.digest[:], a.secret[:]) == 1
	previous := subtle.ConstantTimeCompare(c.digest[:], a.prev[:]) == 1
	switch {
	case !known:
		return "", FailUnknownTunnel
	case a.mode != edgeconfig.TunnelAuthSecret && a.mode != edgeconfig.TunnelAuthSecretOrKey:
		return "", FailSecretNotAllowed
	case current:
		return AuthSecret, ""
	case previous && a.hasPrev && now.Before(a.prevUntil.Add(graceSkew)):
		return AuthSecretPrevious, ""
	case previous && a.hasPrev:
		return "", FailPreviousExpired
	}
	return "", FailBadSecret
}

// detachReason says why a live connection is detached, given check's reason.
func detachReason(reason string) string {
	switch reason {
	case FailUnknownTunnel:
		return "tunnel removed from config"
	case FailBadSecret:
		return "tunnel secret rotated"
	case FailPreviousExpired:
		return "previous tunnel secret expired"
	case FailUnknownKey:
		return "tunnel key removed"
	}
	return "tunnel authentication changed"
}

// tunnelAuths returns the authentication state of a snapshot's tunnels,
// reusing former's for the ones that did not change (parsed keys included).
// A tunnel that cannot be read is left out (and logged): its connectors are
// refused. An unreadable key or previous secret is left out of its tunnel.
func (r *Registry) tunnelAuths(tunnels []edgeconfig.Tunnel, former map[string]*tunnelAuth) map[string]*tunnelAuth {
	next := make(map[string]*tunnelAuth, len(tunnels))
	for _, t := range tunnels {
		if t.ID == "" || !printable(t.ID, maxIDLen) {
			r.log.Warn("ignoring tunnel with an invalid ID", "tunnel", truncate(t.ID, maxIDLen))
			continue
		}
		if f := former[t.ID]; f != nil && f.src == t {
			next[t.ID] = f
			continue
		}
		log := r.log.With("tunnel", t.ID)
		b, err := hex.DecodeString(t.SecretSHA256)
		if err != nil || len(b) != sha256.Size {
			log.Warn("ignoring tunnel with an invalid secret hash")
			continue
		}
		auth, err := t.Auth()
		if err != nil { // never fall back to the secret: the extension may forbid it
			log.Warn("ignoring tunnel with an invalid authentication extension: its connectors are refused", "error", err)
			continue
		}
		a := &tunnelAuth{src: t, mode: auth.Mode, secret: [sha256.Size]byte(b)}
		if auth.PreviousSecretSHA256 != "" {
			b, err := hex.DecodeString(auth.PreviousSecretSHA256)
			if err != nil || len(b) != sha256.Size || auth.PreviousSecretExpiresAt.IsZero() {
				log.Warn("ignoring an invalid previous tunnel secret: it is refused")
			} else {
				a.prev, a.hasPrev, a.prevUntil = [sha256.Size]byte(b), true, auth.PreviousSecretExpiresAt
			}
		}
		for _, k := range auth.Keys {
			// The control plane refuses to register the keys it signs with,
			// but not those it no longer has or got since.
			if _, ok := r.o.ConfigKeys[k.ID]; ok {
				log.Error("ignoring a tunnel key that is also trusted to sign this edge's configs: whoever has the connector's key file can sign them; "+
					"give the connector a key of its own and replace the config signing key", "key_id", k.ID)
				continue
			}
			pub, err := k.Parse()
			if err != nil {
				log.Warn("ignoring an invalid tunnel key: connectors using it are refused", "key_id", truncate(k.ID, maxKeyIDLen), "error", err)
				continue
			}
			if a.keys == nil {
				a.keys = make(map[string]tunnelKey, len(auth.Keys))
			}
			a.keys[k.ID] = tunnelKey{pub: pub, sum: sha256.Sum256([]byte(k.SPKI))}
		}
		next[t.ID] = a
	}
	return next
}

// ---- hellos -----------------------------------------------------------------------

// reserve checks credential c against the current config and takes a
// connection slot of the tunnel: the caller registers the connection or
// gives the slot back (unreserve).
func (r *Registry) reserve(tunnelID string, c credential) (method, reason string) {
	now := r.o.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return "", FailShuttingDown
	}
	if method, reason = r.tunnels[tunnelID].check(c, now); reason != "" {
		return "", reason
	}
	if len(r.conns[tunnelID])+r.pending[tunnelID] >= r.o.MaxConnsPerTunnel {
		return "", FailTooMany
	}
	r.pending[tunnelID]++
	return method, ""
}

// authenticateSecret authenticates a v1 hello and reserves a slot.
func (r *Registry) authenticateSecret(h hello) (c credential, method, reason string) {
	c = credential{digest: sha256.Sum256([]byte(h.Secret))}
	method, reason = r.reserve(h.TunnelID, c)
	return c, method, reason
}

// authenticateKey authenticates a v2 hello received on the TLS connection
// with state cs, and reserves a slot.
//
// The signature is verified without holding r.mu (about 0.15 ms for
// ML-DSA-65): the accept loop and every other hello take that lock.
// (Requests do not.) reserve then applies the config of that moment, so a
// key an Update removed meanwhile is refused.
func (r *Registry) authenticateKey(cs *tls.ConnectionState, h keyHello) (c credential, method, reason string) {
	msg, err := authMessage(cs, h)
	if err != nil {
		return c, "", FailNoExporter
	}
	r.mu.Lock()
	a := r.tunnels[h.TunnelID]
	r.mu.Unlock()
	var key tunnelKey
	found := false
	if a != nil {
		key, found = a.keys[h.KeyID]
		found = found && key.pub.Alg == h.Alg
	}
	c.keyID = h.KeyID
	if !found {
		// Verify all the same, with a key nobody holds: whether a tunnel or
		// a key exists here must not show in the time the refusal takes.
		if d, ok := decoyKeys()[h.Alg]; ok {
			_ = edgeconfig.VerifyTunnelAuth(d, msg, h.Sig)
		}
		if _, reason = a.check(c, r.o.Now()); reason == "" {
			reason = FailUnknownKey // cannot happen: c.keySum is no key's
		}
		return c, "", reason
	}
	c.keySum = key.sum
	if !edgeconfig.VerifyTunnelAuth(key.pub, msg, h.Sig) {
		if _, reason = a.check(c, r.o.Now()); reason == "" {
			reason = FailBadSignature
		}
		return c, "", reason
	}
	method, reason = r.reserve(h.TunnelID, c)
	return c, method, reason
}

// decoyKeys holds one public key of each algorithm whose private key was
// thrown away.
var decoyKeys = sync.OnceValue(func() map[string]edgeconfig.TrustedKey {
	out := map[string]edgeconfig.TrustedKey{}
	if pub, _, err := ed25519.GenerateKey(nil); err == nil {
		out[edgeconfig.AlgEd25519] = edgeconfig.TrustedKey{Alg: edgeconfig.AlgEd25519, Pub: pub}
	}
	if priv, err := mldsa.GenerateKey(mldsa.MLDSA65()); err == nil {
		out[edgeconfig.AlgMLDSA65] = edgeconfig.TrustedKey{Alg: edgeconfig.AlgMLDSA65, Pub: priv.PublicKey()}
	}
	return out
})

// The message a v2 hello signs is authPrefix followed by 32 bytes of the TLS
// connection's exported keying material (RFC 5705, RFC 8446 section 7.5)
// for exporterLabel and authContext. The keying material differs on every
// TLS connection and only its two ends can compute it, so the signature is
// worth nothing on another connection, whoever captured or relayed it. The
// context binds the rest of the hello to it. The connector has its own copy
// of this code (it imports no platform package): a change here breaks every
// connector, and needs a new protocol version.
const (
	// exporterLabel starts with EXPERIMENTAL because RFC 5705 section 4
	// reserves that prefix for labels that are not registered with IANA.
	exporterLabel = "EXPERIMENTAL-platform-tunnel-auth"
	// authPrefix keeps the signature apart from any other use of the key.
	authPrefix = "platform-tunnel-auth-v2\x00"
	ekmLen     = 32
)

// authContext is the exporter context: the protocol version, then each
// field preceded by its length (big-endian, 16 bits).
func authContext(tunnelID, connectorID, alg, keyID string) []byte {
	b := []byte{keyProtocolVersion}
	for _, s := range []string{tunnelID, connectorID, alg, keyID} {
		b = binary.BigEndian.AppendUint16(b, uint16(len(s))) // parseKeyHello bounds them
		b = append(b, s...)
	}
	return b
}

// authMessage returns the message h signs on the connection with state cs.
func authMessage(cs *tls.ConnectionState, h keyHello) ([]byte, error) {
	ekm, err := cs.ExportKeyingMaterial(exporterLabel, authContext(h.TunnelID, h.ConnectorID, h.Alg, h.KeyID), ekmLen)
	if err != nil {
		return nil, err
	}
	if len(ekm) != ekmLen {
		return nil, errors.New("tunnel: short keying material")
	}
	return append([]byte(authPrefix), ekm...), nil
}

// ---- live connections ----------------------------------------------------------------

// recheck returns why the live connection c must go ("": it may stay): the
// grace of the secret it authenticated with may have ended since the last
// Update.
func (r *Registry) recheck(c *conn) string {
	now := r.o.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	_, reason := r.tunnels[c.tunnelID].check(c.cred, now)
	return reason
}

// ConnectedByAuth returns, for every tunnel with a live connection, how many
// it has by what they authenticated with. Before an operator ends a grace,
// no edge should count SecretPrevious on the tunnel; before a tunnel stops
// accepting its secret, no edge should count Secret either.
func (r *Registry) ConnectedByAuth() map[string]AuthCounts {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make(map[string]AuthCounts, len(r.conns))
	for id, cs := range r.conns {
		var n AuthCounts
		for _, c := range cs {
			n.add(c.method, 1)
		}
		out[id] = n
	}
	return out
}

// reportCountsLocked gives Options.OnConnections the current totals. r.mu
// is held, so the hook sees them in order.
func (r *Registry) reportCountsLocked() {
	if f := r.o.OnConnections; f != nil {
		r.hook(func() { f(r.byAuth) })
	}
}

// refused reports a refused hello.
func (r *Registry) refused(reason string) {
	if f := r.o.OnAuthFailure; f != nil {
		r.hook(func() { f(reason) })
	}
}

// accepted reports an authenticated hello.
func (r *Registry) accepted(method string) {
	if f := r.o.OnAuth; f != nil {
		r.hook(func() { f(method) })
	}
}

// hook runs f, recovering a panic.
func (r *Registry) hook(f func()) {
	defer func() {
		if p := recover(); p != nil {
			r.log.Error("tunnel authentication hook panicked", "panic", p)
		}
	}()
	f()
}
