package configsync

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"runtime"
	"strings"
	"testing"
	"testing/iotest"
	"time"
	"weak"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// trustKey returns the trust policy of a new ed25519 key, and the key.
func trustKey(t *testing.T) (edgeconfig.TrustPolicy, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p, err := edgeconfig.NewTrustPolicy(edgeconfig.NewKeys(pub), nil)
	if err != nil {
		t.Fatal(err)
	}
	return p, priv
}

// answering returns a source with policy p whose every request is answered
// 200 with body, without a network.
func answering(t *testing.T, p edgeconfig.TrustPolicy, encoding string, body func() io.Reader) *HTTPSource {
	t.Helper()
	src, err := NewHTTPSource(HTTPSourceOptions{BaseURL: "http://127.0.0.1:1", EdgeID: "edge-1", Client: &http.Client{
		Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			h := http.Header{"Content-Type": {edgeconfig.ContentType}, "Content-Encoding": {encoding}}
			return &http.Response{StatusCode: http.StatusOK, Header: h, Body: io.NopCloser(body())}, nil
		}),
	}})
	if err != nil {
		t.Fatal(err)
	}
	src.SetTrust(p)
	return src
}

// randomConfig is a config with at least n bytes that do not compress,
// signed by key.
func randomConfig(t *testing.T, rev uint64, n int, key ed25519.PrivateKey) *edgeconfig.Config {
	t.Helper()
	b := make([]byte, n)
	_, _ = rand.Read(b)
	c := testConfig("e1", rev, "a")
	c.Certs = []edgeconfig.Cert{{ID: "c1", ChainPEM: base64.StdEncoding.EncodeToString(b)}}
	if err := edgeconfig.Sign(c, key); err != nil {
		t.Fatal(err)
	}
	return c
}

// With trusted keys a source returns what they signed, in every content
// encoding, and refuses every other config by the verifier's own error, with
// the digest of what it received and without contact. The version the edge
// has is no rejection, whoever signed it.
func TestHTTPSourceTrust(t *testing.T) {
	policy, key := trustKey(t)
	_, other := trustKey(t)
	good := randomConfig(t, 2, 1<<20, key) // many blocks
	unsigned, wrong := *good, *good
	unsigned.Signatures, wrong.Signatures = nil, nil
	if err := edgeconfig.Sign(&wrong, other); err != nil {
		t.Fatal(err)
	}
	const refused = "edgeconfig: no signature from a trusted key (ed25519)"
	for _, tc := range []struct {
		name    string
		cfg     *edgeconfig.Config
		have    uint64
		refused bool
		err     string
	}{
		{"trusted", good, 1, false, ""},
		{"unsigned", &unsigned, 1, true, refused},
		{"another key", &wrong, 1, true, refused},
		{"the version it has", good, 2, false, "configsync: poll: server returned config e1/2, the version the edge already has"},
		{"the version it has, unsigned", &unsigned, 2, false, "configsync: poll: server returned config e1/2, the version the edge already has"},
	} {
		plain := []byte(encoding(t, tc.cfg))
		for enc, body := range map[string][]byte{"gzip": gzipBytes(t, plain), "": plain} {
			t.Run(tc.name+"/"+enc, func(t *testing.T) {
				src := answering(t, policy, enc, func() io.Reader { return bytes.NewReader(body) })
				got, err := src.poll(t.Context(), Version{"e1", tc.have})
				if tc.err == "" {
					if err != nil {
						t.Fatal(err)
					}
					assertSameConfig(t, got, tc.cfg)
				} else if got != nil || err == nil || err.Error() != tc.err {
					t.Fatalf("got %v, error %v; want %q", got != nil, err, tc.err)
				}
				var rej *RejectError
				if errors.As(err, &rej) != tc.refused || tc.refused && (rej.Version != Of(good) || rej.Digest != good.Digest) {
					t.Fatalf("rejection %+v, want one: %v", rej, tc.refused)
				}
				if src.LastContact().IsZero() != (tc.err != "") {
					t.Fatalf("last contact %v", src.LastContact())
				}
			})
		}
	}
}

// An answer needs memory for the bytes it has, not for each time it is
// written to: a host that sends single bytes gains nothing.
func TestAnswerMemoryByteByByte(t *testing.T) {
	policy, key := trustKey(t)
	c := randomConfig(t, 2, 300<<10, key)
	c.Signatures = nil
	plain := encoding(t, c)
	src := answering(t, policy, "", func() io.Reader { return iotest.OneByteReader(strings.NewReader(plain)) })
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, err := src.poll(t.Context(), Version{"e1", 1})
	runtime.ReadMemStats(&after)
	if !errors.Is(err, edgeconfig.ErrUnsigned) {
		t.Fatal(err)
	}
	if got, limit := after.TotalAlloc-before.TotalAlloc, uint64(len(plain)+4<<20); got > limit {
		t.Fatalf("an answer of %d bytes took %d bytes of memory, want at most %d", len(plain), got, limit)
	}
}

// A source keeps at most maxAnswer bytes of an answer: one byte more is
// refused, by name, without the rest. What a control plane publishes by
// default (256 MiB before compression) always fits.
func TestAnswerSizeLimit(t *testing.T) {
	policy, key := trustKey(t)
	c := randomConfig(t, 2, 200<<10, key)
	body := gzipBytes(t, []byte(encoding(t, c)))
	src := answering(t, policy, "gzip", func() io.Reader { return bytes.NewReader(body) })
	if src.maxAnswer != 256<<20 {
		t.Fatalf("the limit is %d bytes", src.maxAnswer)
	}
	src.maxAnswer = len(body)
	if _, err := src.poll(t.Context(), Version{}); err != nil {
		t.Fatalf("an answer of exactly the limit: %v", err)
	}
	src.maxAnswer = 100 << 10
	_, err := src.poll(t.Context(), Version{})
	var rej *RejectError
	if !errors.As(err, &rej) || rej.Version != Of(c) || rej.Digest != "" || !strings.HasSuffix(err.Error(), "the answer is larger than the limit of 102400 bytes") {
		t.Fatalf("an answer over the limit: %v", err)
	}
}

// SetTrust applies from the next answer on; a policy without keys accepts
// every config.
func TestSetTrust(t *testing.T) {
	policy, _ := trustKey(t)
	c := testConfig("e1", 2, "a")
	h, srv := startHub(t, HubOptions{}, nil)
	h.Publish(c)
	src := newTestSource(t, srv, "", 20*time.Millisecond)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	for _, p := range []edgeconfig.TrustPolicy{{}, policy, {}} {
		src.SetTrust(p)
		if _, err := src.Next(ctx, Version{}); errors.Is(err, edgeconfig.ErrUnsigned) != (len(p.Keys) > 0) {
			t.Fatalf("with %d keys: %v", len(p.Keys), err)
		}
	}
}

// The bytes of an answer are kept once, and only until they are decoded: a
// config of 256 MiB would else take as much more memory while the edge makes
// the config of it.
func TestAnswerIsReleased(t *testing.T) {
	const n = 64 // blocks
	b := &blockBuffer{limit: n << 16}
	_, _ = b.Write(make([]byte, n<<16))
	if len(b.Buffers) != n {
		t.Fatalf("%d blocks", len(b.Buffers))
	}
	blocks := make([]weak.Pointer[byte], n)
	for i, x := range b.Buffers {
		blocks[i] = weak.Make(&x[0])
	}
	if _, err := io.CopyN(io.Discard, struct{ io.Reader }{&b.Buffers}, n/2<<16); err != nil {
		t.Fatal(err)
	}
	runtime.GC()
	kept := 0
	for _, p := range blocks {
		if p.Value() != nil {
			kept++
		}
	}
	if kept > n/2+1 {
		t.Fatalf("%d of %d blocks kept after half of them was read", kept, n)
	}
	runtime.KeepAlive(b)

	// The second pass reads the blocks themselves, not a copy.
	policy, key := trustKey(t)
	c := randomConfig(t, 2, 24<<20, key)
	plain := []byte(encoding(t, c))
	src := answering(t, policy, "", func() io.Reader { return bytes.NewReader(plain) })
	measure := func(f func()) uint64 {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		f()
		runtime.ReadMemStats(&after)
		return after.TotalAlloc - before.TotalAlloc
	}
	decode := measure(func() {
		if _, _, _, err := decodeEnvelope(bytes.NewReader(plain)); err != nil {
			t.Fatal(err)
		}
	})
	all := measure(func() {
		if _, err := src.poll(t.Context(), Version{"e1", 1}); err != nil {
			t.Fatal(err)
		}
	})
	if limit := decode + uint64(len(plain)) + 8<<20; all > limit {
		t.Fatalf("an answer of %d bytes took %d bytes of memory, want at most %d (%d to decode it)", len(plain), all, limit, decode)
	} else {
		t.Logf("an answer of %d bytes took %d bytes of memory, %d to decode it", len(plain), all, decode)
	}
}
