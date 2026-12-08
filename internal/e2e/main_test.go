package e2e

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/Praximations/cloudflare/internal/testenv"
)

// TestMain fails the run if a test leaks goroutines (an Env not torn down).
func TestMain(m *testing.M) { testenv.Main(m) }

// response is what a visitor got.
type response struct {
	status int
	header http.Header
	body   string
}

// get sends GET url through client (an edge's HTTPClient) and fails the
// test on a transport error.
func get(t *testing.T, client *http.Client, url string) response {
	t.Helper()
	return do(t, client, "GET", url, "")
}

// do sends a request with an optional body.
func do(t *testing.T, client *http.Client, method, url, body string) response {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, url, rd)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("%s %s: read the body: %v", method, url, err)
	}
	return response{status: resp.StatusCode, header: resp.Header, body: string(b)}
}

// text answers every request with body.
func text(body string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, body)
	})
}

// answers returns the answer section of m as presentation strings without
// the header (e.g. "192.0.2.10" for an A record), in order.
func answers(m *dns.Msg) []string {
	return rdata(m.Answer)
}

// rdata returns the RDATA of rrs in presentation form.
func rdata(rrs []dns.RR) []string {
	var out []string
	for _, rr := range rrs {
		out = append(out, strings.TrimSpace(strings.TrimPrefix(rr.String(), rr.Header().String())))
	}
	return out
}
