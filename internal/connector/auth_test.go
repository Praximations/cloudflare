package connector

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// The real signer satisfies the interface; a config signer must not.
var _ KeySigner = (*edgeconfig.TunnelAuthSigner)(nil)

func TestConfigSignerIsNoKeySigner(t *testing.T) {
	s, err := edgeconfig.NewEd25519Signer(ed25519.NewKeyFromSeed(make([]byte, 32)))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := any(s).(KeySigner); ok {
		t.Fatal("a config signing key can be passed as a connector key")
	}
}

func testKey(t *testing.T, alg string) *edgeconfig.TunnelAuthSigner {
	t.Helper()
	var priv crypto.PrivateKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, 32))
	if alg == edgeconfig.AlgMLDSA65 {
		var err error
		if priv, err = mldsa.NewPrivateKey(mldsa.MLDSA65(), bytes.Repeat([]byte{4}, 32)); err != nil {
			t.Fatal(err)
		}
	}
	s, err := edgeconfig.NewTunnelAuthSigner(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// hellosSeen records the hello lines a fake edge received.
type hellosSeen struct {
	mu    sync.Mutex
	lines []string // "<protocol> <line>"
	valid []bool   // v2: the signature is the key's for that connection
}

func (s *hellosSeen) record(key *edgeconfig.TunnelAuthSigner) func(int, *tls.Conn, []byte) {
	return func(_ int, tc *tls.Conn, line []byte) {
		cs := tc.ConnectionState()
		ok := false
		var h struct {
			TunnelID    string `json:"tunnel_id"`
			ConnectorID string `json:"connector_id"`
			Alg         string `json:"alg"`
			KeyID       string `json:"key_id"`
			Sig         string `json:"sig"`
		}
		if cs.NegotiatedProtocol == ALPN2 && key != nil && json.Unmarshal(line, &h) == nil {
			ctx := []byte{2}
			for _, f := range []string{h.TunnelID, h.ConnectorID, h.Alg, h.KeyID} {
				ctx = append(append(ctx, 0, byte(len(f))), f...)
			}
			ekm, err := cs.ExportKeyingMaterial("EXPERIMENTAL-platform-tunnel-auth", ctx, 32)
			sig, berr := base64.StdEncoding.DecodeString(h.Sig)
			ok = err == nil && berr == nil && h.KeyID == key.KeyID() && h.Alg == key.Alg() &&
				edgeconfig.VerifyTunnelAuth(key.Public(), append([]byte("platform-tunnel-auth-v2\x00"), ekm...), sig)
		}
		s.mu.Lock()
		s.lines, s.valid = append(s.lines, cs.NegotiatedProtocol+" "+string(line)), append(s.valid, ok)
		s.mu.Unlock()
	}
}

func (s *hellosSeen) snapshot() ([]string, []bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.lines), slices.Clone(s.valid)
}

func (s *hellosSeen) count() int { l, _ := s.snapshot(); return len(l) }

type logBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}
func (b *logBuffer) String() string { b.mu.Lock(); defer b.mu.Unlock(); return b.b.String() }

func (b *logBuffer) logger() *slog.Logger { return slog.New(slog.NewTextHandler(b, nil)) }

// TestSecretHelloUnchanged: without a key the connector is, on the wire,
// the one built at 80e418e: it offers platform-tunnel/1 alone (also to an
// edge that prefers /2) and writes the same bytes.
func TestSecretHelloUnchanged(t *testing.T) {
	var seen hellosSeen
	e := newFakeEdge(t, func(e *fakeEdge) { e.alpn, e.onLine = []string{ALPN2, ALPN}, seen.record(nil) })
	start(t, testOptions(e.addr), nil)
	e.nextConn(t)
	lines, _ := seen.snapshot()
	const want = `platform-tunnel/1 {"v":1,"tunnel_id":"tn_1","secret":"s3cret","connector_id":"c-test","version":"dev"}`
	if len(lines) != 1 || lines[0] != want {
		t.Fatalf("hellos %q, want %q", lines, want)
	}
}

func TestKeyHello(t *testing.T) {
	for _, alg := range []string{edgeconfig.AlgEd25519, edgeconfig.AlgMLDSA65} {
		t.Run(alg, func(t *testing.T) {
			key := testKey(t, alg)
			var seen hellosSeen
			var logs logBuffer
			e := newFakeEdge(t, func(e *fakeEdge) { e.alpn, e.onLine = []string{ALPN2, ALPN}, seen.record(key) })
			o := testOptions(e.addr)
			o.Key, o.Logger = key, logs.logger() // with the secret beside it
			start(t, o, nil)
			e.nextConn(t)
			lines, valid := seen.snapshot()
			if len(lines) != 1 || !valid[0] || !strings.HasPrefix(lines[0], `platform-tunnel/2 {"v":2,"tunnel_id":"tn_1","connector_id":"c-test","version":"dev","alg":"`+alg+`","key_id":"`+key.KeyID()+`","sig":"`) {
				t.Fatalf("hellos %q, valid %v", lines, valid)
			}
			if strings.Contains(lines[0], "s3cret") {
				t.Fatal("the secret was sent to an edge that supports keys")
			}
			waitFor(t, "the log line", func() bool { return strings.Contains(logs.String(), "tunnel connected") })
			if !strings.Contains(logs.String(), "auth=key") {
				t.Errorf("log does not say how:\n%s", logs.String())
			}
		})
	}
}

// TestRefusedKeyNeverFallsBack: an edge that negotiated platform-tunnel/2
// and refuses the key, whatever it answers, never gets the secret; the
// operator sees an error.
func TestRefusedKeyNeverFallsBack(t *testing.T) {
	key := testKey(t, edgeconfig.AlgEd25519)
	answers := []string{"authentication failed", "unsupported protocol version", "malformed hello", "send the secret instead", "too many connections for this tunnel", "edge shutting down"}
	var seen hellosSeen
	var logs logBuffer
	e := newFakeEdge(t, func(e *fakeEdge) {
		e.alpn, e.onLine = []string{ALPN2, ALPN}, seen.record(key)
		e.decide = func(n int, _ hello) (reply, string) { return reply{Error: answers[n%len(answers)]}, "" }
	})
	o := testOptions(e.addr)
	o.Key, o.Logger = key, logs.logger()
	rn := start(t, o, nil)
	waitFor(t, "several attempts", func() bool { return seen.count() >= 2*len(answers) })
	_ = rn.stop(t)
	lines, valid := seen.snapshot()
	for i, l := range lines {
		if !strings.HasPrefix(l, ALPN2+" ") || strings.Contains(l, "s3cret") || strings.Contains(l, `"secret"`) || !valid[i] {
			t.Fatalf("attempt %d: %s (valid %v)", i, l, valid[i])
		}
	}
	out := logs.String()
	if !strings.Contains(out, "level=ERROR") || !strings.Contains(out, "edge refused the connector's key") || !strings.Contains(out, key.KeyID()) {
		t.Errorf("no error naming the key:\n%s", out)
	}
	if strings.Contains(out, "s3cret") {
		t.Error("the log shows the secret")
	}
	// The operator may have done both things already, or have rolled the
	// control plane back to a release that publishes no keys.
	for _, hint := range []string{"the edge may not have received it yet", "pending_edges", "The tunnel secret is not sent instead", "restart the connector without its key"} {
		if !strings.Contains(out, hint) {
			t.Errorf("the error does not say %q:\n%s", hint, out)
		}
	}
	// Registering the key again cures none of the other refusals.
	for l := range strings.Lines(out) {
		if strings.Contains(l, "edge refused the connector's key") && !strings.Contains(l, `reason="authentication failed"`) {
			t.Errorf("a refusal that is not about the key asks to register it: %s", l)
		}
	}
}

// TestRefusedKeyWithoutSecret: a connector with a key alone is not told to
// use a secret it does not have.
func TestRefusedKeyWithoutSecret(t *testing.T) {
	var logs logBuffer
	e := newFakeEdge(t, func(e *fakeEdge) {
		e.alpn = []string{ALPN2, ALPN}
		e.decide = func(int, hello) (reply, string) { return reply{Error: "authentication failed"}, "" }
	})
	o := testOptions(e.addr)
	o.Key, o.Secret, o.Logger = testKey(t, edgeconfig.AlgEd25519), "", logs.logger()
	start(t, o, nil)
	waitFor(t, "the error", func() bool { return strings.Contains(logs.String(), "edge refused the connector's key") })
	if out := logs.String(); !strings.Contains(out, "may not have received it yet") || strings.Contains(out, "tunnel secret") {
		t.Errorf("log:\n%s", out)
	}
}

// TestOlderEdge: against an edge that knows only platform-tunnel/1, a
// connector with both sends its secret on the same connection and warns; a
// connector with a key alone sends nothing and says what to do.
func TestOlderEdge(t *testing.T) {
	key := testKey(t, edgeconfig.AlgMLDSA65)
	t.Run("key and secret", func(t *testing.T) {
		var seen hellosSeen
		var logs logBuffer
		e := newFakeEdge(t, func(e *fakeEdge) { e.onLine = seen.record(key) })
		o := testOptions(e.addr)
		o.Key, o.Logger = key, logs.logger()
		start(t, o, nil)
		e.nextConn(t)
		if lines, _ := seen.snapshot(); len(lines) != 1 || !strings.HasPrefix(lines[0], `platform-tunnel/1 {"v":1,`) || !strings.Contains(lines[0], "s3cret") {
			t.Fatalf("hellos %q", lines)
		}
		waitFor(t, "the log line", func() bool { return strings.Contains(logs.String(), "tunnel connected") })
		out := logs.String()
		if !strings.Contains(out, "level=WARN msg=\"edge does not support key authentication: sending the tunnel secret\"") || !strings.Contains(out, "auth=secret") {
			t.Errorf("no warning:\n%s", out)
		}
	})
	t.Run("key only", func(t *testing.T) {
		var seen hellosSeen
		var logs logBuffer
		e := newFakeEdge(t, func(e *fakeEdge) { e.onLine = seen.record(key) })
		o := testOptions(e.addr)
		o.Key, o.Secret, o.Logger = key, "", logs.logger()
		start(t, o, nil)
		waitFor(t, "two attempts", func() bool { return strings.Count(logs.String(), "edge does not support key authentication") >= 2 })
		if n := seen.count(); n != 0 {
			t.Fatalf("sent %d hellos", n)
		}
		if !strings.Contains(logs.String(), "upgrade the edge") {
			t.Errorf("no hint:\n%s", logs.String())
		}
	})
}

// TestDowngradedEdgeIsAnError: an address that supported keys and stops
// doing so gets the secret (a rolled back edge must keep working), but the
// operator sees an error, not the ordinary warning.
func TestDowngradedEdgeIsAnError(t *testing.T) {
	key := testKey(t, edgeconfig.AlgEd25519)
	var logs logBuffer
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	defer wg.Wait()
	defer ln.Close()
	protos := make(chan string, 16)
	wg.Go(func() {
		for n := 0; ; n++ {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			c := &tls.Config{Certificates: []tls.Certificate{edgeCert().cert}, NextProtos: []string{ALPN2, ALPN}}
			if n > 0 {
				c.NextProtos = []string{ALPN}
			}
			tc := tls.Server(nc, c)
			_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
			if line, err := readLine(tc, maxKeyLineSize); err == nil && strings.Contains(string(line), `"v":`) {
				select {
				case protos <- tc.ConnectionState().NegotiatedProtocol:
				default:
				}
			}
			_ = tc.Close()
		}
	})
	o := testOptions(ln.Addr().String())
	o.Key, o.Logger = key, logs.logger()
	rn := start(t, o, nil)
	if a, b := <-protos, <-protos; a != ALPN2 || b != ALPN {
		t.Fatalf("hellos on %s, then %s", a, b)
	}
	_ = rn.stop(t)
	if out := logs.String(); !strings.Contains(out, "level=ERROR msg=\"edge supported key authentication before and does not now") {
		t.Errorf("no error:\n%s", out)
	}
}

// failingKey is a KeySigner whose private key cannot be used.
type failingKey struct{ alg, id string }

func (k failingKey) Alg() string                           { return k.alg }
func (k failingKey) KeyID() string                         { return k.id }
func (k failingKey) SignTunnelAuth([]byte) ([]byte, error) { return nil, errors.New("no key here") }

func TestSigningFailureSendsNothing(t *testing.T) {
	var seen hellosSeen
	var logs logBuffer
	e := newFakeEdge(t, func(e *fakeEdge) { e.alpn, e.onLine = []string{ALPN2, ALPN}, seen.record(nil) })
	o := testOptions(e.addr)
	o.Key, o.Logger = failingKey{"ed25519", "0123456789abcdef"}, logs.logger()
	start(t, o, nil)
	waitFor(t, "two attempts", func() bool { return strings.Count(logs.String(), "sign hello: no key here") >= 2 })
	if n := seen.count(); n != 0 {
		t.Fatalf("sent %d hellos", n)
	}
}

func TestKeyOptions(t *testing.T) {
	key := testKey(t, edgeconfig.AlgEd25519)
	for name, tc := range map[string]struct {
		secret string
		key    KeySigner
		ok     bool
	}{
		"secret":         {"s", nil, true},
		"key":            {"", key, true},
		"both":           {"s", key, true},
		"neither":        {"", nil, false},
		"key without id": {"", failingKey{"ed25519", ""}, false},
		"no algorithm":   {"", failingKey{"", "0123456789abcdef"}, false},
		"odd key id":     {"", failingKey{"ed25519", "a b"}, false},
		"long secret":    {strings.Repeat("s", maxSecretLen+1), key, false},
	} {
		o := testOptions("127.0.0.1:1")
		o.Secret, o.Key = tc.secret, tc.key
		r, err := newRunner(o)
		if (err == nil) != tc.ok {
			t.Errorf("%s: %v", name, err)
		}
		if r != nil {
			r.kill()
		}
	}
}

// TestAuthMessageVector pins this package's copy of the signed message to
// the same bytes as the edge's (internal/edge/tunnel).
func TestAuthMessageVector(t *testing.T) {
	const want = "02" + "0004" + "746e5f61" + "0003" + "632d31" + "0007" + "65643235353139" + "0010" + "30313233343536373839616263646566"
	if got := hex.EncodeToString(authContext("tn_a", "c-1", "ed25519", "0123456789abcdef")); got != want {
		t.Errorf("context %s, want %s", got, want)
	}
	if exporterLabel != "EXPERIMENTAL-platform-tunnel-auth" || authPrefix != "platform-tunnel-auth-v2\x00" || ekmLen != 32 {
		t.Errorf("label %q, prefix %q, %d bytes", exporterLabel, authPrefix, ekmLen)
	}
}

// TestLeakCheckSeesNetHTTP: the leak check of TestMain catches a leaked
// HTTP/2 connection, which runs in net/http's internal package.
func TestLeakCheckSeesNetHTTP(t *testing.T) {
	const marker = "net/http/internal/http2."
	var others []string
	for _, m := range leakMarkers {
		if m != marker {
			others = append(others, m)
		}
	}
	reported := func() bool { // on the strength of the marker alone
		for _, s := range strings.Split(leakedStacks(), "\n\n") {
			if strings.Contains(s, marker) && !slices.ContainsFunc(others, func(m string) bool { return strings.Contains(s, m) }) {
				return true
			}
		}
		return false
	}
	// The connections of the test before this one end in the background.
	waitFor(t, "the connections of earlier tests to go", func() bool { return !reported() })
	protos := new(http.Protocols)
	protos.SetUnencryptedHTTP2(true)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Protocols: protos, Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	tr := &http.Transport{Protocols: protos}
	res, err := (&http.Client{Transport: tr}).Get("http://" + ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, res.Body)
	_ = res.Body.Close()
	if res.ProtoMajor != 2 {
		t.Fatalf("%s", res.Proto)
	}
	waitFor(t, "the open connection to be reported", reported)
	tr.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
	_ = srv.Close()
	<-done
	waitFor(t, "the closed connection to go", func() bool { return !reported() })
}
