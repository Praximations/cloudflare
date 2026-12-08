package testenv

import (
	"io"
	"net/http"
	"net/netip"
	"testing"
)

// TestHTTPClientFrom checks that the edge sees a visitor at the client's
// source address.
func TestHTTPClientFrom(t *testing.T) {
	env := Start(t, Options{})
	origin := env.Origin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.Header.Get("X-Edge-Client-IP"))
	}))
	_, rev := site(t, env, origin)
	env.WaitApplied(rev)
	for _, src := range []string{"127.0.0.1", "127.0.1.5"} {
		resp, err := env.HTTPClientFrom(0, netip.MustParseAddr(src)).Get("http://www.example.test/")
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(b) != src {
			t.Fatalf("from %s: %d, the origin saw client IP %q", src, resp.StatusCode, b)
		}
	}
}
