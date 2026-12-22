package tunnel

import (
	"bufio"
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/Praximations/cloudflare/internal/connector"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// ---- helpers ----------------------------------------------------------------

// newKey returns a new connector key of alg.
func newKey(t testing.TB, alg string) *edgeconfig.TunnelAuthSigner {
	t.Helper()
	var priv crypto.PrivateKey
	var err error
	if alg == edgeconfig.AlgMLDSA65 {
		priv, err = mldsa.GenerateKey(mldsa.MLDSA65())
	} else {
		_, priv, err = ed25519.GenerateKey(rand.Reader)
	}
	if err != nil {
		t.Fatal(err)
	}
	s, err := edgeconfig.NewTunnelAuthSigner(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// withAuth returns tn with the authentication a, its keys being keys'.
func withAuth(t testing.TB, tn edgeconfig.Tunnel, a edgeconfig.TunnelAuth, keys ...*edgeconfig.TunnelAuthSigner) edgeconfig.Tunnel {
	t.Helper()
	for _, k := range keys {
		tk, err := edgeconfig.NewTunnelKey(k.Public())
		if err != nil {
			t.Fatal(err)
		}
		a.Keys = append(a.Keys, tk)
	}
	if err := tn.SetAuth(a); err != nil {
		t.Fatal(err)
	}
	if a.Mode == edgeconfig.TunnelAuthKey {
		tn.SecretSHA256 = edgeconfig.NoTunnelSecret
	}
	return tn
}

// keyTun is a tunnel that accepts only keys.
func keyTun(t testing.TB, id string, keys ...*edgeconfig.TunnelAuthSigner) edgeconfig.Tunnel {
	t.Helper()
	return withAuth(t, tun(id, ""), edgeconfig.TunnelAuth{Mode: edgeconfig.TunnelAuthKey}, keys...)
}

// graceTun is a tunnel in a secret rotation's grace.
func graceTun(t testing.TB, id, secret, prev string, until time.Time) edgeconfig.Tunnel {
	t.Helper()
	return withAuth(t, tun(id, secret), edgeconfig.TunnelAuth{PreviousSecretSHA256: hashHex(prev), PreviousSecretExpiresAt: until})
}

// authRecorder records what the authentication hooks report.
type authRecorder struct {
	mu     sync.Mutex
	ok     map[string]int
	failed map[string]int
	conns  AuthCounts
}

func (a *authRecorder) options(o Options) Options {
	a.ok, a.failed = map[string]int{}, map[string]int{}
	o.OnAuth = func(m string) { a.mu.Lock(); a.ok[m]++; a.mu.Unlock() }
	o.OnAuthFailure = func(r string) { a.mu.Lock(); a.failed[r]++; a.mu.Unlock() }
	o.OnConnections = func(c AuthCounts) { a.mu.Lock(); a.conns = c; a.mu.Unlock() }
	return o
}

func (a *authRecorder) failures(reason string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.failed[reason]
}

func (a *authRecorder) successes(method string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.ok[method]
}

func (a *authRecorder) connections() AuthCounts {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.conns
}

// testClock is the edge's clock (Options.Now) in tests that move it.
type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) Now() time.Time          { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *testClock) Set(t time.Time)         { c.mu.Lock(); c.t = t; c.mu.Unlock() }
func newTestClock() *testClock               { return &testClock{t: time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)} }
func (c *testClock) Advance(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

// testKeyHello is the v2 hello as an independent client writes it: these
// tests do not use the edge's own encoder.
type testKeyHello struct {
	V           int    `json:"v"`
	TunnelID    string `json:"tunnel_id"`
	Secret      string `json:"secret,omitempty"`
	ConnectorID string `json:"connector_id"`
	Version     string `json:"version"`
	Alg         string `json:"alg"`
	KeyID       string `json:"key_id"`
	Sig         string `json:"sig"`
}

// testAuthMessage builds the signed message of a v2 hello from the
// documented format (package doc), not with the edge's code.
func testAuthMessage(t testing.TB, tc *tls.Conn, h testKeyHello) []byte {
	t.Helper()
	ctx := []byte{2}
	for _, s := range []string{h.TunnelID, h.ConnectorID, h.Alg, h.KeyID} {
		ctx = binary.BigEndian.AppendUint16(ctx, uint16(len(s)))
		ctx = append(ctx, s...)
	}
	cs := tc.ConnectionState()
	ekm, err := cs.ExportKeyingMaterial("EXPERIMENTAL-platform-tunnel-auth", ctx, 32)
	if err != nil {
		t.Fatal(err)
	}
	return append([]byte("platform-tunnel-auth-v2\x00"), ekm...)
}

// signedHello returns a valid v2 hello for connection tc.
func signedHello(t testing.TB, tc *tls.Conn, k *edgeconfig.TunnelAuthSigner, tunnelID, connectorID string) testKeyHello {
	t.Helper()
	h := testKeyHello{V: 2, TunnelID: tunnelID, ConnectorID: connectorID, Version: "test", Alg: k.Alg(), KeyID: k.KeyID()}
	sig, err := k.SignTunnelAuth(testAuthMessage(t, tc, h))
	if err != nil {
		t.Fatal(err)
	}
	h.Sig = base64.StdEncoding.EncodeToString(sig)
	return h
}

func (h testKeyHello) line(t testing.TB) string {
	t.Helper()
	b, err := json.Marshal(h)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// exchange sends one line on tc and returns the edge's answer and whether
// the edge then closed the connection.
func exchange(t testing.TB, tc *tls.Conn, line string) (answer string, closed bool) {
	t.Helper()
	_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(tc, line+"\n"); err != nil {
		t.Fatalf("write hello: %v", err)
	}
	br := bufio.NewReader(tc)
	answer, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read reply: %v", err)
	}
	_, err = br.ReadByte()
	return strings.TrimSuffix(answer, "\n"), errors.Is(err, io.EOF) || isConnReset(err)
}

const (
	answerOK     = `{"ok":true}`
	answerDenied = `{"ok":false,"error":"authentication failed"}`
)

// ---- negative tests -----------------------------------------------------------

// TestKeyHelloRefused: every way a key hello can be wrong is refused with a
// closed connection, counted under its reason, and attaches nothing.
func TestKeyHelloRefused(t *testing.T) {
	for _, alg := range []string{edgeconfig.AlgEd25519, edgeconfig.AlgMLDSA65} {
		t.Run(alg, func(t *testing.T) {
			other := edgeconfig.AlgMLDSA65
			if alg == other {
				other = edgeconfig.AlgEd25519
			}
			key, onB, stranger := newKey(t, alg), newKey(t, alg), newKey(t, alg)
			var rec authRecorder
			e := startEdge(t, rec.options(Options{}),
				keyTun(t, "tn_a", key), keyTun(t, "tn_b", onB, key), tun("tn_secret", "s"),
				withAuth(t, tun("tn_either", "s"), edgeconfig.TunnelAuth{Mode: edgeconfig.TunnelAuthSecretOrKey}, key))

			raw := func(h testKeyHello) []byte {
				b, err := base64.StdEncoding.DecodeString(h.Sig)
				if err != nil {
					t.Fatal(err)
				}
				return b
			}
			// A valid hello captured from another connection, that connection
			// still open.
			captured := signedHello(t, dialTLS(t, e.addr, ALPN2), key, "tn_a", "raw")

			cases := []struct {
				name   string
				hello  func(tc *tls.Conn) testKeyHello
				reason string
			}{
				{"replayed on another connection", func(*tls.Conn) testKeyHello { return captured }, FailBadSignature},
				{"signed for another tunnel", func(tc *tls.Conn) testKeyHello {
					h := signedHello(t, tc, key, "tn_a", "raw")
					h.TunnelID = "tn_b" // where the same key is registered too
					return h
				}, FailBadSignature},
				{"signed for another connector ID", func(tc *tls.Conn) testKeyHello {
					h := signedHello(t, tc, key, "tn_a", "raw")
					h.ConnectorID = "raw2"
					return h
				}, FailBadSignature},
				{"another algorithm named", func(tc *tls.Conn) testKeyHello {
					h := signedHello(t, tc, key, "tn_a", "raw")
					h.Alg = other
					return h
				}, FailUnknownKey},
				{"another algorithm named and signed", func(tc *tls.Conn) testKeyHello {
					h := testKeyHello{V: 2, TunnelID: "tn_a", ConnectorID: "raw", Version: "t", Alg: other, KeyID: key.KeyID()}
					sig, err := key.SignTunnelAuth(testAuthMessage(t, tc, h))
					if err != nil {
						t.Fatal(err)
					}
					h.Sig = base64.StdEncoding.EncodeToString(sig)
					return h
				}, FailUnknownKey},
				{"unknown algorithm", func(tc *tls.Conn) testKeyHello {
					h := signedHello(t, tc, key, "tn_a", "raw")
					h.Alg = "none"
					return h
				}, FailUnknownKey},
				{"truncated signature", func(tc *tls.Conn) testKeyHello {
					h := signedHello(t, tc, key, "tn_a", "raw")
					h.Sig = base64.StdEncoding.EncodeToString(raw(h)[:len(raw(h))-1])
					return h
				}, FailBadSignature},
				{"one-byte signature", func(tc *tls.Conn) testKeyHello {
					h := signedHello(t, tc, key, "tn_a", "raw")
					h.Sig = "AA=="
					return h
				}, FailBadSignature},
				{"zero signature", func(tc *tls.Conn) testKeyHello {
					h := signedHello(t, tc, key, "tn_a", "raw")
					h.Sig = base64.StdEncoding.EncodeToString(make([]byte, len(raw(h))))
					return h
				}, FailBadSignature},
				{"flipped bit", func(tc *tls.Conn) testKeyHello {
					h := signedHello(t, tc, key, "tn_a", "raw")
					b := raw(h)
					b[10] ^= 1
					h.Sig = base64.StdEncoding.EncodeToString(b)
					return h
				}, FailBadSignature},
				{"another key's signature", func(tc *tls.Conn) testKeyHello {
					h := testKeyHello{V: 2, TunnelID: "tn_a", ConnectorID: "raw", Version: "t", Alg: alg, KeyID: key.KeyID()}
					sig, err := stranger.SignTunnelAuth(testAuthMessage(t, tc, h))
					if err != nil {
						t.Fatal(err)
					}
					h.Sig = base64.StdEncoding.EncodeToString(sig)
					return h
				}, FailBadSignature},
				{"unregistered key", func(tc *tls.Conn) testKeyHello { return signedHello(t, tc, stranger, "tn_a", "raw") }, FailUnknownKey},
				{"key of another tunnel", func(tc *tls.Conn) testKeyHello { return signedHello(t, tc, onB, "tn_a", "raw") }, FailUnknownKey},
				{"unknown tunnel", func(tc *tls.Conn) testKeyHello { return signedHello(t, tc, key, "tn_nope", "raw") }, FailUnknownTunnel},
				{"tunnel on its secret", func(tc *tls.Conn) testKeyHello { return signedHello(t, tc, key, "tn_secret", "raw") }, FailKeyNotAllowed},
				{"unregistered key on secret_or_key", func(tc *tls.Conn) testKeyHello { return signedHello(t, tc, stranger, "tn_either", "raw") }, FailUnknownKey},
			}
			want := map[string]int{}
			for _, tc := range cases {
				conn := dialTLS(t, e.addr, ALPN2)
				answer, closed := exchange(t, conn, tc.hello(conn).line(t))
				if answer != answerDenied || !closed {
					t.Errorf("%s: answer %s, closed %v", tc.name, answer, closed)
				}
				want[tc.reason]++
				if got := rec.failures(tc.reason); got != want[tc.reason] {
					t.Errorf("%s: %d failures counted as %s, want %d", tc.name, got, tc.reason, want[tc.reason])
				}
			}
			if got := e.r.Connected(); len(got) != 0 || rec.successes(AuthKey) != 0 {
				t.Fatalf("attached: %v, %d authenticated", got, rec.successes(AuthKey))
			}
			// The same steps without a mistake are accepted: the refusals
			// above are for the reasons they name.
			for _, id := range []string{"tn_a", "tn_b", "tn_either"} {
				conn := dialTLS(t, e.addr, ALPN2)
				if answer, _ := exchange(t, conn, signedHello(t, conn, key, id, "raw").line(t)); answer != answerOK {
					t.Fatalf("a valid hello for %s: %s", id, answer)
				}
			}
			if rec.successes(AuthKey) != 3 {
				t.Errorf("%d key authentications counted, want 3", rec.successes(AuthKey))
			}
		})
	}
}

// TestKeyHelloMalformed: hellos that break the protocol on platform-tunnel/2.
func TestKeyHelloMalformed(t *testing.T) {
	key := newKey(t, edgeconfig.AlgEd25519)
	var rec authRecorder
	e := startEdge(t, rec.options(Options{}), keyTun(t, "tn_a", key), tun("tn_secret", "s"),
		withAuth(t, tun("tn_either", "s"), edgeconfig.TunnelAuth{Mode: edgeconfig.TunnelAuthSecretOrKey}, key))
	mutate := func(f func(*testKeyHello)) func(*tls.Conn) string {
		return func(tc *tls.Conn) string {
			h := signedHello(t, tc, key, "tn_a", "raw")
			f(&h)
			return h.line(t)
		}
	}
	for _, tc := range []struct {
		name string
		line func(*tls.Conn) string
		want string
	}{
		{"not json", func(*tls.Conn) string { return "hello" }, rejMalformed},
		{"no version", mutate(func(h *testKeyHello) { h.V = 0 }), rejVersion},
		{"version 3", mutate(func(h *testKeyHello) { h.V = 3 }), rejVersion},
		// The secret has no place on platform-tunnel/2, where the key works.
		{"v1 secret hello", func(*tls.Conn) string { return helloLine("tn_either", "s") }, rejVersion},
		{"the secret besides the key", mutate(func(h *testKeyHello) { h.TunnelID, h.Secret = "tn_either", "s" }), rejMalformed},
		{"no signature", mutate(func(h *testKeyHello) { h.Sig = "" }), rejMalformed},
		{"signature not base64", mutate(func(h *testKeyHello) { h.Sig = "%%%" }), rejMalformed},
		{"no key id", mutate(func(h *testKeyHello) { h.KeyID = "" }), rejMalformed},
		{"long key id", mutate(func(h *testKeyHello) { h.KeyID = strings.Repeat("a", 65) }), rejMalformed},
		{"no algorithm", mutate(func(h *testKeyHello) { h.Alg = "" }), rejMalformed},
		{"no tunnel", mutate(func(h *testKeyHello) { h.TunnelID = "" }), rejMalformed},
		{"tunnel with a space", mutate(func(h *testKeyHello) { h.TunnelID = "tn a" }), rejMalformed},
		{"control character in the connector ID", mutate(func(h *testKeyHello) { h.ConnectorID = "a\n" }), rejMalformed},
		{"line too long", mutate(func(h *testKeyHello) { h.Sig = strings.Repeat("A", maxKeyHelloSize) }), rejMalformed},
	} {
		conn := dialTLS(t, e.addr, ALPN2)
		answer, closed := exchange(t, conn, tc.line(conn))
		if want := `{"ok":false,"error":"` + tc.want + `"}`; answer != want || !closed {
			t.Errorf("%s: answer %s, closed %v; want %s", tc.name, answer, closed, want)
		}
	}
	// And a v2 hello where only the secret protocol was negotiated.
	conn := dialTLS(t, e.addr, ALPN)
	if answer, closed := exchange(t, conn, signedHello(t, conn, key, "tn_a", "raw").line(t)); answer != `{"ok":false,"error":"unsupported protocol version"}` || !closed {
		t.Errorf("v2 hello on %s: %s, closed %v", ALPN, answer, closed)
	}
	if got := e.r.Connected(); len(got) != 0 {
		t.Fatalf("attached: %v", got)
	}
	if v, m := rec.failures(FailVersion), rec.failures(FailMalformed); v != 4 || m != 11 {
		t.Errorf("counted %d version and %d malformed failures, want 4 and 11", v, m)
	}
}

// TestSecretOnKeyTunnelRefused: a tunnel in mode key accepts no secret at
// all, the digest the config carries for older edges included.
func TestSecretOnKeyTunnelRefused(t *testing.T) {
	key := newKey(t, edgeconfig.AlgEd25519)
	var rec authRecorder
	// Even a config that still carries a real digest beside mode key.
	leaky := keyTun(t, "tn_leaky", key)
	leaky.SecretSHA256 = hashHex("s")
	e := startEdge(t, rec.options(Options{}), keyTun(t, "tn_key", key), leaky, keyTun(t, "tn_nokeys"))
	secrets := []string{"s", edgeconfig.NoTunnelSecret, "0", strings.Repeat("\\u0000", 32)}
	for _, id := range []string{"tn_key", "tn_leaky", "tn_nokeys"} {
		for _, secret := range secrets {
			line := fmt.Sprintf(`{"v":1,"tunnel_id":%q,"secret":"%s","connector_id":"raw","version":"test"}`, id, secret)
			if answer, closed := rawHello(t, e.addr, line); answer != answerDenied || !closed {
				t.Errorf("%s, secret %q: %s, closed %v", id, secret, answer, closed)
			}
		}
	}
	if got := rec.failures(FailSecretNotAllowed); got != 3*len(secrets) {
		t.Errorf("%d refusals counted as %s, want %d", got, FailSecretNotAllowed, 3*len(secrets))
	}
	if got := e.r.Connected(); len(got) != 0 {
		t.Fatalf("attached: %v", got)
	}
}

// TestInvalidAuthFailsClosed: a tunnel whose authentication cannot be read
// refuses every connector, never falling back to its secret; an unreadable
// key or previous secret is left out and the rest works.
func TestInvalidAuthFailsClosed(t *testing.T) {
	key, other := newKey(t, edgeconfig.AlgEd25519), newKey(t, edgeconfig.AlgMLDSA65)
	var logs syncBuffer
	var rec authRecorder
	ext := func(id, line string) edgeconfig.Tunnel {
		tn := tun(id, "s")
		tn.Name += "\n" + line
		return tn
	}
	badKey := withAuth(t, tun("tn_badkey", "s"), edgeconfig.TunnelAuth{Mode: edgeconfig.TunnelAuthSecretOrKey}, key, other)
	badKey.Name = strings.Replace(badKey.Name, other.KeyID(), key.KeyID()[:15]+"x", 1)
	soon := time.Now().Add(time.Hour)
	e := startEdge(t, rec.options(Options{Logger: slog.New(slog.NewTextHandler(&logs, nil))}),
		ext("tn_v2", `tunnel-auth/2 {"mode":"secret"}`),
		ext("tn_junk", `tunnel-auth/1 {`),
		ext("tn_mode", `tunnel-auth/1 {"mode":"open"}`),
		ext("tn_later", `something-else/7 {}`), // not about authentication: ignored
		badKey,
		withAuth(t, tun("tn_prev", "s"), edgeconfig.TunnelAuth{PreviousSecretSHA256: "zz", PreviousSecretExpiresAt: soon}),
		withAuth(t, tun("tn_noend", "s"), edgeconfig.TunnelAuth{PreviousSecretSHA256: hashHex("old")}))
	for _, id := range []string{"tn_v2", "tn_junk", "tn_mode"} {
		if answer, closed := rawHello(t, e.addr, helloLine(id, "s")); answer != answerDenied || !closed {
			t.Errorf("%s: %s, closed %v", id, answer, closed)
		}
	}
	for _, id := range []string{"tn_prev", "tn_noend"} {
		if answer, _ := rawHello(t, e.addr, helloLine(id, "old")); answer != answerDenied {
			t.Errorf("%s, previous secret: %s", id, answer)
		}
	}
	for _, id := range []string{"tn_later", "tn_badkey", "tn_prev", "tn_noend"} {
		if answer, _ := rawHello(t, e.addr, helloLine(id, "s")); answer != answerOK {
			t.Errorf("%s, current secret: %s", id, answer)
		}
	}
	for _, k := range []*edgeconfig.TunnelAuthSigner{key, other} {
		conn := dialTLS(t, e.addr, ALPN2)
		want := answerOK
		if k == other {
			want = answerDenied
		}
		if answer, _ := exchange(t, conn, signedHello(t, conn, k, "tn_badkey", "raw").line(t)); answer != want {
			t.Errorf("tn_badkey, %s key: %s, want %s", k.Alg(), answer, want)
		}
	}
	out := logs.String()
	for _, want := range []string{"tn_v2", "tn_junk", "tn_mode", "tn_prev", "tn_noend", "ignoring an invalid tunnel key"} {
		if !strings.Contains(out, want) {
			t.Errorf("no log line about %s", want)
		}
	}
	for _, secret := range []string{hashHex("s"), hashHex("old"), "tunnel-auth/"} {
		if strings.Contains(out, secret) {
			t.Errorf("the log shows %s", secret)
		}
	}
}

// ---- secret rotation with a grace -----------------------------------------------

// TestSecretGrace: during a rotation's grace both secrets work, and the
// connections on the previous one stay; after its end (plus the clock
// allowance) they are detached and the previous secret is refused.
func TestSecretGrace(t *testing.T) {
	clock := newTestClock()
	var rec authRecorder
	e := startEdge(t, rec.options(Options{Now: clock.Now, PingInterval: 50 * time.Millisecond}), tun("tn_a", "old"))
	svc := serveText(t, "ok")
	startConnector(t, connector.Options{Edges: []string{e.addr}, TunnelID: "tn_a", Secret: "old", Service: svc, ConnectorID: "c-old"})
	waitFor(t, "the connector", connected(e, "tn_a"))
	first := e.conns("tn_a")[0]
	if got := rec.connections(); got != (AuthCounts{Secret: 1}) {
		t.Fatalf("connections before the rotation: %+v", got)
	}

	until := clock.Now().Add(24 * time.Hour)
	e.r.Update([]edgeconfig.Tunnel{graceTun(t, "tn_a", "new", "old", until)})
	// No connection came or went, yet the one there now rides on the
	// previous secret: an operator must see that before ending the grace.
	if got := rec.connections(); got != (AuthCounts{SecretPrevious: 1}) {
		t.Fatalf("connections after the rotation: %+v, want the old one as secret_previous", got)
	}
	if got := e.r.ConnectedByAuth(); len(got) != 1 || got["tn_a"] != (AuthCounts{SecretPrevious: 1}) {
		t.Fatalf("ConnectedByAuth = %+v", got)
	}
	startConnector(t, connector.Options{Edges: []string{e.addr}, TunnelID: "tn_a", Secret: "new", Service: svc, ConnectorID: "c-new"})
	waitFor(t, "the second connector", func() bool { return e.connCount("tn_a") == 2 })
	if got := e.r.ConnectedByAuth()["tn_a"]; got != (AuthCounts{Secret: 1, SecretPrevious: 1}) {
		t.Fatalf("ConnectedByAuth = %+v", got)
	}
	// The next snapshot with the same tunnel changes nothing.
	e.r.Update([]edgeconfig.Tunnel{graceTun(t, "tn_a", "new", "old", until)})
	if e.connCount("tn_a") != 2 || !slices.Contains(e.conns("tn_a"), first) {
		t.Fatal("a snapshot during the grace detached a connection")
	}

	// Until the end plus the allowance, new connections may use it too.
	try := func(secret string) string {
		tc := dialTLS(t, e.addr, ALPN)
		defer tc.Close()
		answer, _ := exchange(t, tc, helloLine("tn_a", secret))
		return answer
	}
	for _, at := range []time.Duration{-time.Second, 0, graceSkew - time.Second} {
		clock.Set(until.Add(at))
		if got := try("old"); got != answerOK {
			t.Fatalf("previous secret at end%+v: %s", at, got)
		}
	}
	waitFor(t, "the raw connections to go", func() bool { return e.connCount("tn_a") == 2 })
	if !slices.Contains(e.conns("tn_a"), first) {
		t.Fatal("the old connection went before the end of the grace")
	}

	clock.Set(until.Add(graceSkew))
	if got := try("old"); got != answerDenied || rec.failures(FailPreviousExpired) == 0 {
		t.Fatalf("previous secret at the end: %s, %d failures counted", got, rec.failures(FailPreviousExpired))
	}
	waitFor(t, "the old connection to be detached", func() bool { return e.connCount("tn_a") == 1 })
	if slices.Contains(e.conns("tn_a"), first) {
		t.Fatal("detached the wrong connection")
	}
	waitFor(t, "the gauge", func() bool { return rec.connections() == (AuthCounts{Secret: 1}) })
	if got := try("new"); got != answerOK {
		t.Fatalf("current secret after the end: %s", got)
	}
}

// TestSecretGraceEndedEarly: a snapshot without the previous secret detaches
// its connections at once, whatever the clocks say.
func TestSecretGraceEndedEarly(t *testing.T) {
	var rec authRecorder
	e := startEdge(t, rec.options(Options{PingInterval: time.Hour}), graceTun(t, "tn_a", "new", "old", time.Now().Add(time.Hour)))
	old := startConnector(t, connector.Options{Edges: []string{e.addr}, TunnelID: "tn_a", Secret: "old", Service: serveText(t, "ok")})
	waitFor(t, "the connector", connected(e, "tn_a"))
	if rec.successes(AuthSecretPrevious) != 1 {
		t.Fatal("not counted as secret_previous")
	}
	e.r.Update([]edgeconfig.Tunnel{tun("tn_a", "new")})
	if e.connCount("tn_a") != 0 {
		t.Fatal("still attached")
	}
	waitFor(t, "the reconnect to be refused", func() bool { return rec.failures(FailBadSecret) > 0 })
	old.stop(t)
}

// ---- keys -------------------------------------------------------------------------

func TestKeyAuthServes(t *testing.T) {
	for _, alg := range []string{edgeconfig.AlgEd25519, edgeconfig.AlgMLDSA65} {
		t.Run(alg, func(t *testing.T) {
			key := newKey(t, alg)
			var rec authRecorder
			var logs syncBuffer
			e := startEdge(t, rec.options(Options{Logger: slog.New(slog.NewTextHandler(&logs, nil))}), keyTun(t, "tn_a", key))
			startConnector(t, connector.Options{Edges: []string{e.addr}, TunnelID: "tn_a", Key: key, Service: serveText(t, "via "+alg)})
			waitFor(t, "the connector", connected(e, "tn_a"))
			if code, body := get(t, e, "tn_a", "http://site.example/"); code != 200 || body != "via "+alg {
				t.Fatalf("%d %q", code, body)
			}
			if got := e.r.ConnectedByAuth()["tn_a"]; got != (AuthCounts{Key: 1}) || rec.connections() != got || rec.successes(AuthKey) != 1 {
				t.Fatalf("counts %+v, gauge %+v, %d authentications", got, rec.connections(), rec.successes(AuthKey))
			}
			waitFor(t, "the log line", func() bool { return strings.Contains(logs.String(), "tunnel connector attached") })
			if out := logs.String(); !strings.Contains(out, "auth=key") || !strings.Contains(out, "key_id="+key.KeyID()) {
				t.Errorf("the attach line does not name the key:\n%s", out)
			}
		})
	}
}

// TestKeyRemovedDetaches: removing a key detaches its connections and
// refuses new ones; the tunnel's other keys are not disturbed.
func TestKeyRemovedDetaches(t *testing.T) {
	keep, drop := newKey(t, edgeconfig.AlgEd25519), newKey(t, edgeconfig.AlgEd25519)
	var rec authRecorder
	var logs syncBuffer
	e := startEdge(t, rec.options(Options{Logger: slog.New(slog.NewTextHandler(&logs, nil))}), keyTun(t, "tn_a", keep, drop))
	svc := serveText(t, "ok")
	for i, k := range []*edgeconfig.TunnelAuthSigner{keep, drop} {
		startConnector(t, connector.Options{Edges: []string{e.addr}, TunnelID: "tn_a", Key: k, ConnectorID: fmt.Sprintf("c-%d", i), Service: svc})
		waitFor(t, "a connector", func() bool { return e.connCount("tn_a") == i+1 })
	}
	e.r.Update([]edgeconfig.Tunnel{keyTun(t, "tn_a", keep)})
	if cs := e.conns("tn_a"); len(cs) != 1 || cs[0].connectorID != "c-0" {
		t.Fatalf("connections after the removal: %+v", cs)
	}
	waitFor(t, "the removed key's reconnect to be refused", func() bool { return rec.failures(FailUnknownKey) > 0 })
	waitFor(t, "the log line", func() bool { return strings.Contains(logs.String(), `reason="tunnel key removed"`) })
	if e.connCount("tn_a") != 1 {
		t.Fatalf("%d connections", e.connCount("tn_a"))
	}
}

// TestConfigKeyDoesNotAuthenticate: a registered key that the edge also
// trusts to sign its configs (one the control plane signed with before, or
// was given after the key was registered) opens no tunnel, and the log says
// why, once. The tunnel's other keys and its secret are not affected.
func TestConfigKeyDoesNotAuthenticate(t *testing.T) {
	for _, alg := range []string{edgeconfig.AlgEd25519, edgeconfig.AlgMLDSA65} {
		t.Run(alg, func(t *testing.T) {
			shared, own := newKey(t, alg), newKey(t, alg)
			var rec authRecorder
			var logs syncBuffer
			tn := withAuth(t, tun("tn_a", "s"), edgeconfig.TunnelAuth{Mode: edgeconfig.TunnelAuthSecretOrKey}, shared, own)
			e := startEdge(t, rec.options(Options{
				Logger:     slog.New(slog.NewTextHandler(&logs, nil)),
				ConfigKeys: edgeconfig.Keys{shared.KeyID(): shared.Public()},
			}), tn)
			try := func(k *edgeconfig.TunnelAuthSigner) string {
				conn := dialTLS(t, e.addr, ALPN2)
				defer conn.Close()
				answer, _ := exchange(t, conn, signedHello(t, conn, k, "tn_a", "raw").line(t))
				return answer
			}
			if got := try(shared); got != answerDenied || rec.failures(FailUnknownKey) != 1 {
				t.Errorf("a config key: answer %s, %d refusals as unknown_key", got, rec.failures(FailUnknownKey))
			}
			if got := try(own); got != answerOK {
				t.Errorf("the tunnel's other key: %s", got)
			}
			attachRaw(t, e, "tn_a", "s")
			e.r.Update([]edgeconfig.Tunnel{tn, tun("tn_b", "x")}) // tn_a is unchanged
			n := 0
			for l := range strings.Lines(logs.String()) {
				if strings.Contains(l, "trusted to sign this edge's configs") {
					n++
					if !strings.Contains(l, "level=ERROR") || !strings.Contains(l, "tunnel=tn_a") || !strings.Contains(l, "key_id="+shared.KeyID()) {
						t.Errorf("log line %s", l)
					}
				}
			}
			if n != 1 {
				t.Errorf("logged %d times:\n%s", n, logs.String())
			}
		})
	}
}

// TestAuthModeMatrix: which credential each mode accepts, and that a mode
// change detaches exactly the connections it no longer allows.
func TestAuthModeMatrix(t *testing.T) {
	key := newKey(t, edgeconfig.AlgEd25519)
	mode := func(m string) edgeconfig.Tunnel {
		tn := withAuth(t, tun("tn_a", "s"), edgeconfig.TunnelAuth{Mode: m}, key)
		return tn
	}
	var rec authRecorder
	e := startEdge(t, rec.options(Options{}))
	trySecret := func() string {
		conn := dialTLS(t, e.addr, ALPN)
		defer conn.Close()
		answer, _ := exchange(t, conn, helloLine("tn_a", "s"))
		return answer
	}
	tryKey := func() string {
		conn := dialTLS(t, e.addr, ALPN2)
		defer conn.Close()
		answer, _ := exchange(t, conn, signedHello(t, conn, key, "tn_a", "raw").line(t))
		return answer
	}
	for _, tc := range []struct{ mode, secret, key string }{
		{edgeconfig.TunnelAuthSecret, answerOK, answerDenied},
		{edgeconfig.TunnelAuthSecretOrKey, answerOK, answerOK},
		{edgeconfig.TunnelAuthKey, answerDenied, answerOK},
	} {
		e.r.Update([]edgeconfig.Tunnel{mode(tc.mode)})
		if s, k := trySecret(), tryKey(); s != tc.secret || k != tc.key {
			t.Errorf("mode %s: secret %s, key %s", tc.mode, s, k)
		}
	}

	e.r.Update([]edgeconfig.Tunnel{mode(edgeconfig.TunnelAuthSecretOrKey)})
	waitFor(t, "the raw connections to go", func() bool { return e.connCount("tn_a") == 0 })
	svc := serveText(t, "ok")
	startConnector(t, connector.Options{Edges: []string{e.addr}, TunnelID: "tn_a", Secret: "s", ConnectorID: "c-secret", Service: svc})
	startConnector(t, connector.Options{Edges: []string{e.addr}, TunnelID: "tn_a", Key: key, ConnectorID: "c-key", Service: svc})
	waitFor(t, "both connectors", func() bool { return e.r.ConnectedByAuth()["tn_a"] == AuthCounts{Secret: 1, Key: 1} })
	e.r.Update([]edgeconfig.Tunnel{mode(edgeconfig.TunnelAuthKey)})
	if cs := e.conns("tn_a"); len(cs) != 1 || cs[0].connectorID != "c-key" {
		t.Fatalf("after secret_or_key to key: %+v", cs)
	}
	e.r.Update([]edgeconfig.Tunnel{mode(edgeconfig.TunnelAuthSecret)})
	waitFor(t, "the secret connector only", func() bool { return e.r.ConnectedByAuth()["tn_a"] == AuthCounts{Secret: 1} })
}

// TestRevocationDuringHandshake: a credential revoked between a hello's
// check and its registration attaches nothing (one rule, check, decides
// both), and concurrent snapshots cannot make a revoked key slip through.
func TestRevocationDuringHandshake(t *testing.T) {
	key := newKey(t, edgeconfig.AlgEd25519)
	r := NewRegistry(Options{Logger: quietLogger()})
	defer r.Close()
	pub, err := edgeconfig.NewTunnelKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	r.Update([]edgeconfig.Tunnel{keyTun(t, "tn_a", key)})
	cred := credential{keyID: key.KeyID(), keySum: sha256.Sum256([]byte(pub.SPKI))}
	if _, reason := r.reserve("tn_a", cred); reason != "" {
		t.Fatalf("reserve: %s", reason)
	}
	r.Update([]edgeconfig.Tunnel{keyTun(t, "tn_a")})
	if err := r.register(&conn{tunnelID: "tn_a", cred: cred}); !errors.Is(err, errRevoked) {
		t.Fatalf("register after the key was removed: %v", err)
	}
	// The same key ID with another key behind it is another credential.
	forged := cred
	forged.keySum[0] ^= 1
	r.Update([]edgeconfig.Tunnel{keyTun(t, "tn_a", key)})
	if _, reason := r.reserve("tn_a", forged); reason != FailUnknownKey {
		t.Fatalf("another key under the same ID: %q", reason)
	}

	e := startEdge(t, Options{}, keyTun(t, "tn_a", key))
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		for on := false; ; on = !on {
			select {
			case <-stop:
				return
			default:
			}
			if on {
				e.r.Update([]edgeconfig.Tunnel{keyTun(t, "tn_a", key)})
			} else {
				e.r.Update([]edgeconfig.Tunnel{keyTun(t, "tn_a")})
			}
		}
	})
	for range 30 {
		conn := dialTLS(t, e.addr, ALPN2)
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = io.WriteString(conn, signedHello(t, conn, key, "tn_a", "raw").line(t)+"\n")
		_, _ = readLine(conn, maxHelloSize)
	}
	close(stop)
	wg.Wait()
	e.r.Update([]edgeconfig.Tunnel{keyTun(t, "tn_a")}) // revoked for good
	if n := e.connCount("tn_a"); n != 0 {
		t.Fatalf("%d connections outlive their key", n)
	}
}

// ---- compatibility -------------------------------------------------------------------

// helloV1 is a hello line as connectors built at 80e418e write it.
const helloV1 = `{"v":1,"tunnel_id":"tn_a","secret":"s","connector_id":"c-0123456789ab","version":"dev"}`

// TestFormerConnectorAccepted: a connector that knows only the secret and
// platform-tunnel/1 works in the modes that accept the secret.
func TestFormerConnectorAccepted(t *testing.T) {
	key := newKey(t, edgeconfig.AlgEd25519)
	e := startEdge(t, Options{})
	for mode, want := range map[string]string{
		edgeconfig.TunnelAuthSecret: answerOK, edgeconfig.TunnelAuthSecretOrKey: answerOK, edgeconfig.TunnelAuthKey: answerDenied,
	} {
		e.r.Update([]edgeconfig.Tunnel{withAuth(t, tun("tn_a", "s"), edgeconfig.TunnelAuth{Mode: mode}, key)})
		tc := dialTLS(t, e.addr, "platform-tunnel/1")
		if p := tc.ConnectionState().NegotiatedProtocol; p != "platform-tunnel/1" {
			t.Fatalf("negotiated %q", p)
		}
		if answer, _ := exchange(t, tc, helloV1); answer != want {
			t.Errorf("mode %s: %s, want %s", mode, answer, want)
		}
	}
}

// TestALPNPreference: a peer that offers both protocols gets v2 whatever
// its order, so it knows before it sends anything that keys work here.
func TestALPNPreference(t *testing.T) {
	e := startEdge(t, Options{})
	for _, tc := range []struct {
		offer []string
		want  string
	}{
		{[]string{ALPN2, ALPN}, ALPN2}, {[]string{ALPN, ALPN2}, ALPN2}, {[]string{ALPN}, ALPN}, {[]string{ALPN2}, ALPN2},
	} {
		if got := dialTLS(t, e.addr, tc.offer...).ConnectionState().NegotiatedProtocol; got != tc.want {
			t.Errorf("offered %v: negotiated %q, want %q", tc.offer, got, tc.want)
		}
	}
}

// TestAuthMessageVector pins the signed message: the connector's copy of
// this code is pinned to the same bytes (internal/connector).
func TestAuthMessageVector(t *testing.T) {
	ctx := authContext("tn_a", "c-1", "ed25519", "0123456789abcdef")
	const want = "02" + "0004" + "746e5f61" + "0003" + "632d31" + "0007" + "65643235353139" + "0010" + "30313233343536373839616263646566"
	if got := hex.EncodeToString(ctx); got != want {
		t.Errorf("context %s, want %s", got, want)
	}
	if exporterLabel != "EXPERIMENTAL-platform-tunnel-auth" || authPrefix != "platform-tunnel-auth-v2\x00" {
		t.Errorf("label %q, prefix %q", exporterLabel, authPrefix)
	}
	// Moving a byte from one field to the next is another context.
	if bytes.Equal(authContext("tn_a", "bc", "x", "y"), authContext("tn_ab", "c", "x", "y")) {
		t.Error("the context does not delimit its fields")
	}
}

// ---- what the wire carries --------------------------------------------------------------

// capture is a TCP relay that records what the client sends.
type capture struct {
	addr string
	mu   sync.Mutex
	sent []byte
}

func startCapture(t *testing.T, edge string) *capture {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	c := &capture{addr: ln.Addr().String()}
	var wg sync.WaitGroup
	var mu sync.Mutex
	var open []net.Conn
	wg.Go(func() {
		for {
			in, err := ln.Accept()
			if err != nil {
				return
			}
			out, err := net.Dial("tcp", edge)
			if err != nil {
				_ = in.Close()
				continue
			}
			mu.Lock()
			open = append(open, in, out)
			mu.Unlock()
			wg.Go(func() { _, _ = io.Copy(io.MultiWriter(out, c), in); _ = out.Close() })
			wg.Go(func() { _, _ = io.Copy(in, out); _ = in.Close() })
		}
	})
	t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		for _, nc := range open {
			_ = nc.Close()
		}
		mu.Unlock()
		wg.Wait()
	})
	return c
}

func (c *capture) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sent = append(c.sent, p...)
	return len(p), nil
}

func (c *capture) bytes() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return bytes.Clone(c.sent)
}

// decryptClient returns what a TLS 1.3 client sent as application data on
// the captured connection, using the secrets of its key log.
func decryptClient(t *testing.T, sent []byte, keyLog string, suite uint16) []byte {
	t.Helper()
	var secret []byte
	for line := range strings.Lines(keyLog) {
		if f := strings.Fields(line); len(f) == 3 && f[0] == "CLIENT_TRAFFIC_SECRET_0" {
			secret, _ = hex.DecodeString(f[2])
		}
	}
	if secret == nil {
		t.Fatalf("no CLIENT_TRAFFIC_SECRET_0 in the key log")
	}
	newHash, keyLen := sha256.New, 16
	switch suite {
	case tls.TLS_AES_128_GCM_SHA256:
	case tls.TLS_CHACHA20_POLY1305_SHA256:
		keyLen = 32
	case tls.TLS_AES_256_GCM_SHA384:
		newHash, keyLen = sha512.New384, 32
	default:
		t.Fatalf("cipher suite %#x", suite)
	}
	expand := func(label string, n int) []byte { // HKDF-Expand-Label, RFC 8446 7.1
		label = "tls13 " + label
		info := append([]byte{0, byte(n), byte(len(label))}, label...)
		out, err := hkdf.Expand(newHash, secret, string(append(info, 0)), n)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	key, iv := expand("key", keyLen), expand("iv", 12)
	var aead cipher.AEAD
	var err error
	if suite == tls.TLS_CHACHA20_POLY1305_SHA256 {
		aead, err = chacha20poly1305.New(key)
	} else {
		var block cipher.Block
		if block, err = aes.NewCipher(key); err == nil {
			aead, err = cipher.NewGCM(block)
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	var plain []byte
	seq := uint64(0)
	for len(sent) >= 5 {
		n := 5 + int(binary.BigEndian.Uint16(sent[3:5]))
		if len(sent) < n {
			break // still arriving
		}
		hdr, body := sent[:5], sent[5:n]
		sent = sent[n:]
		if hdr[0] != 23 {
			continue
		}
		nonce := bytes.Clone(iv)
		for i := range 8 {
			nonce[11-i] ^= byte(seq >> (8 * i))
		}
		p, err := aead.Open(nil, nonce, body, hdr)
		if err != nil {
			if seq != 0 {
				t.Fatalf("record %d does not decrypt", seq)
			}
			continue // the handshake's encrypted messages (Finished)
		}
		seq++
		p = bytes.TrimRight(p, "\x00")
		if len(p) > 0 && p[len(p)-1] == 23 {
			plain = append(plain, p[:len(p)-1]...)
		}
	}
	return plain
}

// TestWireCarriesNoReusableCredential decrypts what a connector really sent
// (with the secrets of its TLS key log) and replays it: a key hello opens
// no other connection. The same capture of a secret hello does, which is
// what key authentication is for.
func TestWireCarriesNoReusableCredential(t *testing.T) {
	edPriv := ed25519.NewKeyFromSeed(randBytes(t, 32))
	mlPriv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(mlPriv)
	if err != nil {
		t.Fatal(err)
	}
	const secret = "a-secret-that-must-not-travel"
	for _, tc := range []struct {
		name    string
		key     crypto.PrivateKey
		private [][]byte // what must never be sent
		replay  string
	}{
		{"ed25519", edPriv, [][]byte{edPriv.Seed(), edPriv, []byte(secret)}, answerDenied},
		{"mldsa65", mlPriv, [][]byte{mlPriv.Bytes(), der, []byte(secret)}, answerDenied},
		{"secret", nil, nil, answerOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var key *edgeconfig.TunnelAuthSigner
			tn := tun("tn_a", secret)
			if tc.key != nil {
				if key, err = edgeconfig.NewTunnelAuthSigner(tc.key); err != nil {
					t.Fatal(err)
				}
				// The secret works on this tunnel too: sending it would be seen.
				tn = withAuth(t, tn, edgeconfig.TunnelAuth{Mode: edgeconfig.TunnelAuthSecretOrKey}, key)
			}
			e := startEdge(t, Options{}, tn)
			tap := startCapture(t, e.addr)
			var keyLog syncBuffer
			suite := make(chan uint16, 16)
			o := connector.Options{
				Edges: []string{tap.addr}, TunnelID: "tn_a", Secret: secret, Service: serveText(t, "ok"),
				ConfigureTLS: func(c *tls.Config) { c.KeyLogWriter = &keyLog },
				OnHandshake:  func(tc *tls.Conn) { suite <- tc.ConnectionState().CipherSuite },
			}
			if key != nil {
				o.Key = key // with the secret configured beside it
			}
			c := startConnector(t, o)
			waitFor(t, "the connector", connected(e, "tn_a"))
			if code, _ := get(t, e, "tn_a", "http://site.example/"); code != 200 {
				t.Fatalf("status %d", code)
			}
			c.stop(t)
			waitFor(t, "the connection to go", func() bool { return e.connCount("tn_a") == 0 })

			plain := decryptClient(t, tap.bytes(), keyLog.String(), <-suite)
			line, _, ok := bytes.Cut(plain, []byte("\n"))
			if !ok || !bytes.Contains(line, []byte(`"tunnel_id":"tn_a"`)) {
				t.Fatalf("decrypted %d bytes, no hello first: %.80q", len(plain), plain)
			}
			for i, p := range tc.private {
				for enc, s := range map[string]string{"raw": string(p), "hex": hex.EncodeToString(p), "base64": base64.StdEncoding.EncodeToString(p)} {
					if bytes.Contains(plain, []byte(s)) {
						t.Errorf("private value %d (%s) was sent", i, enc)
					}
				}
			}
			protos := []string{ALPN2, ALPN}
			if tc.key == nil {
				protos = []string{ALPN}
			}
			for range 3 {
				if answer, _ := exchange(t, dialTLS(t, e.addr, protos...), string(line)); answer != tc.replay {
					t.Fatalf("the captured hello replayed on a fresh connection: %s, want %s", answer, tc.replay)
				}
			}
		})
	}
}

// TestRelayCannotForwardKeyHello: a relay that terminates the connector's
// TLS with a valid edge certificate (a compromised edge, or DNS hijacking
// with a misissued certificate) sees the whole hello, but cannot use it on
// its own connection to another edge, even at once.
func TestRelayCannotForwardKeyHello(t *testing.T) {
	key := newKey(t, edgeconfig.AlgEd25519)
	var rec authRecorder
	e := startEdge(t, rec.options(Options{}), withAuth(t, tun("tn_a", "s"), edgeconfig.TunnelAuth{Mode: edgeconfig.TunnelAuthSecretOrKey}, key))
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{edgeCert().cert}, NextProtos: []string{ALPN2, ALPN}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	answers := make(chan string, 1)
	var wg sync.WaitGroup
	defer wg.Wait()
	wg.Go(func() {
		in, err := ln.Accept()
		if err != nil {
			return
		}
		defer in.Close()
		_ = in.SetDeadline(time.Now().Add(5 * time.Second))
		line, err := readLine(in, maxKeyHelloSize)
		if err != nil {
			answers <- err.Error()
			return
		}
		out, err := tls.Dial("tcp", e.addr, &tls.Config{ServerName: edgeName, RootCAs: edgeCert().pool, NextProtos: []string{ALPN2}})
		if err != nil {
			answers <- err.Error()
			return
		}
		defer out.Close()
		_ = out.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = out.Write(append(line, '\n'))
		answer, _ := readLine(out, maxHelloSize)
		answers <- string(answer)
	})
	startConnector(t, connector.Options{Edges: []string{ln.Addr().String()}, TunnelID: "tn_a", Key: key, Secret: "s", Service: "http://127.0.0.1:1"})
	if got := <-answers; got != answerDenied || rec.failures(FailBadSignature) != 1 {
		t.Fatalf("the relayed hello: %s (%d bad signatures counted)", got, rec.failures(FailBadSignature))
	}
	_ = ln.Close()
}

// TestAuthLabels: the hooks report only the labels the metrics are created
// with.
func TestAuthLabels(t *testing.T) {
	if got := AuthMethods(); !slices.Equal(got, []string{AuthSecret, AuthSecretPrevious, AuthKey}) {
		t.Errorf("AuthMethods = %v", got)
	}
	seen := map[string]bool{}
	for _, r := range AuthFailureReasons() {
		if seen[r] || refusals[r].wire == "" || refusals[r].detail == "" {
			t.Errorf("reason %q: duplicate, or without a wire answer or log detail", r)
		}
		seen[r] = true
	}
	if len(seen) != len(refusals) {
		t.Errorf("%d reasons listed, %d in use", len(seen), len(refusals))
	}
}

func randBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}
