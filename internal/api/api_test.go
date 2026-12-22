package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/certs"
	"github.com/Praximations/cloudflare/internal/compile"
	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/store"
)

const testToken = "s3cret-token"

func quietLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

type apiEnv struct {
	srv   *httptest.Server
	svc   *control.Service
	hub   *configsync.Hub
	store *store.Memory
	ca    *certs.DevCA
}

// newAPI starts a dev-mode control plane (publisher and certificate manager
// running, dev CA registered) behind the API on 127.0.0.1.
func newAPI(t *testing.T, tokens ...string) *apiEnv {
	t.Helper()
	return newAPIWith(t, func(*control.Options) {}, tokens...)
}

// newAPIWith is newAPI with mod applied to the control plane's options.
func newAPIWith(t *testing.T, mod func(*control.Options), tokens ...string) *apiEnv {
	t.Helper()
	if tokens == nil {
		tokens = []string{"other-token", testToken}
	}
	st := store.NewMemory()
	hub := configsync.NewHub(configsync.HubOptions{Logger: quietLogger()})
	o := control.Options{
		Store: st,
		Hub:   hub,
		Platform: compile.Platform{
			EdgeAddrs: []edgeconfig.EdgeAddr{{IP: "192.0.2.10"}},
			Nameservers: []compile.Nameserver{
				{Host: "ns1.platform.test", Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.53")}},
				{Host: "ns2.platform.test", Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.54")}},
			},
			Zone: "platform.test",
		},
		DevMode:          true,
		CertLoopInterval: 20 * time.Millisecond,
		Logger:           quietLogger(),
	}
	mod(&o)
	svc, err := control.New(o)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := svc.EnsureDevCA(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = svc.Run(ctx)
	}()
	srv := httptest.NewServer(New(Options{Service: svc, Hub: hub, Tokens: tokens, Logger: quietLogger()}))
	t.Cleanup(func() {
		srv.Close()
		cancel()
		<-done
		st.Close()
	})
	return &apiEnv{srv: srv, svc: svc, hub: hub, store: st, ca: ca}
}

type response struct {
	status int
	header http.Header
	body   []byte
}

// do sends a request with the admin token. body may be nil, a string (sent
// verbatim) or a value encoded as JSON. hdr holds header name/value pairs.
func (e *apiEnv) do(t *testing.T, method, path string, body any, hdr ...string) *response {
	t.Helper()
	return e.doAuth(t, "Bearer "+testToken, method, path, body, hdr...)
}

func (e *apiEnv) doAuth(t *testing.T, auth, method, path string, body any, hdr ...string) *response {
	t.Helper()
	var rd io.Reader
	switch b := body.(type) {
	case nil:
	case string:
		rd = strings.NewReader(b)
	default:
		raw, err := json.Marshal(b)
		if err != nil {
			t.Fatal(err)
		}
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, e.srv.URL+path, rd)
	if err != nil {
		t.Fatal(err)
	}
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := e.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return &response{status: resp.StatusCode, header: resp.Header, body: b}
}

// want fails unless the response has the given status.
func (r *response) want(t *testing.T, status int) *response {
	t.Helper()
	if r.status != status {
		t.Fatalf("status = %d, want %d; body: %s", r.status, status, r.body)
	}
	return r
}

// write checks the headers every successful write carries.
func (r *response) write(t *testing.T, status int) *response {
	t.Helper()
	r.want(t, status)
	if rev, err := strconv.ParseUint(r.header.Get("X-Config-Revision"), 10, 64); err != nil || rev == 0 {
		t.Fatalf("X-Config-Revision = %q", r.header.Get("X-Config-Revision"))
	}
	return r
}

func (r *response) rev(t *testing.T) uint64 {
	t.Helper()
	rev, err := strconv.ParseUint(r.header.Get("X-Config-Revision"), 10, 64)
	if err != nil {
		t.Fatalf("X-Config-Revision = %q", r.header.Get("X-Config-Revision"))
	}
	return rev
}

func (r *response) decode(t *testing.T, v any) {
	t.Helper()
	if err := json.Unmarshal(r.body, v); err != nil {
		t.Fatalf("decode %s: %v", r.body, err)
	}
}

// errCode returns the error code of an error response, checking the
// envelope's shape.
func (r *response) errCode(t *testing.T) string {
	t.Helper()
	var body struct {
		Error struct {
			Code    string             `json:"code"`
			Message string             `json:"message"`
			Details []model.FieldError `json:"details"`
		} `json:"error"`
	}
	r.decode(t, &body)
	if body.Error.Code == "" || body.Error.Message == "" || body.Error.Details == nil {
		t.Fatalf("malformed error envelope: %s", r.body)
	}
	return body.Error.Code
}

type list[T any] struct {
	Items      []T     `json:"items"`
	NextCursor *string `json:"next_cursor"`
}

func decodeList[T any](t *testing.T, r *response) []T {
	t.Helper()
	var l list[T]
	r.decode(t, &l)
	if l.Items == nil || l.NextCursor == nil || *l.NextCursor != "" {
		t.Fatalf("malformed list envelope: %s", r.body)
	}
	return l.Items
}

// createZone creates a zone without automatic certificates, so background
// issuance does not change its version under the test.
func (e *apiEnv) createZone(t *testing.T, name string) *model.Zone {
	t.Helper()
	var z model.Zone
	e.do(t, "POST", "/api/v1/zones", map[string]any{"name": name, "settings": map[string]any{"auto_certificates": false}}).
		write(t, http.StatusCreated).decode(t, &z)
	return &z
}

func etag(v uint64) string { return fmt.Sprintf("%q", strconv.FormatUint(v, 10)) }

// The control plane does not publish the Go toolchain version
// (runtime.Version) to callers without a token: not in /healthz, a 401,
// an unknown path or the edge endpoints.
func TestUnauthenticatedResponsesDoNotRevealTheToolchain(t *testing.T) {
	e := newAPI(t)
	ver := runtime.Version()
	for _, path := range []string{"/healthz", "/api/v1/zones", "/api/v1/status", "/edge/v1/config", "/nope"} {
		r := e.doAuth(t, "", "GET", path, nil)
		if strings.Contains(string(r.body), ver) {
			t.Errorf("GET %s (%d) reveals %s: %s", path, r.status, ver, r.body)
		}
		for k, vv := range r.header {
			if strings.Contains(strings.Join(vv, " "), ver) {
				t.Errorf("GET %s: header %s reveals %s", path, k, ver)
			}
		}
	}
}

func TestHealthzAndAuth(t *testing.T) {
	e := newAPI(t)
	e.doAuth(t, "", "GET", "/healthz", nil).want(t, http.StatusOK)
	tests := []struct {
		name string
		auth string
		want int
	}{
		{"no header", "", http.StatusUnauthorized},
		{"wrong token", "Bearer nope", http.StatusUnauthorized},
		{"token prefix", "Bearer " + testToken[:4], http.StatusUnauthorized},
		{"basic", "Basic " + testToken, http.StatusUnauthorized},
		{"empty bearer", "Bearer ", http.StatusUnauthorized},
		{"valid", "Bearer " + testToken, http.StatusOK},
		{"scheme case", "bearer " + testToken, http.StatusOK},
		{"second token", "Bearer other-token", http.StatusOK},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := e.doAuth(t, tc.auth, "GET", "/api/v1/zones", nil).want(t, tc.want)
			if tc.want == http.StatusUnauthorized {
				if r.errCode(t) != "unauthorized" || r.header.Get("WWW-Authenticate") == "" {
					t.Errorf("401 without envelope or challenge: %v %s", r.header, r.body)
				}
			}
		})
	}
	// Unknown /api paths are not revealed to unauthenticated callers.
	e.doAuth(t, "", "GET", "/api/v1/nope", nil).want(t, http.StatusUnauthorized)

	none := newAPI(t, []string{""}...)
	none.do(t, "GET", "/api/v1/zones", nil).want(t, http.StatusUnauthorized)
	none.doAuth(t, "Bearer ", "GET", "/api/v1/zones", nil).want(t, http.StatusUnauthorized)
}

func sumOf(token string) [sha256.Size]byte { return sha256.Sum256([]byte(token)) }

func TestPrincipalInContext(t *testing.T) {
	s := &server{tokens: nil, log: quietLogger()}
	s.tokens = append(s.tokens, sumOf("a"), sumOf("b"))
	var got Principal
	h := s.authenticate(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, _ = PrincipalFromContext(r.Context())
	}))
	req := httptest.NewRequest("GET", "/api/v1/zones", nil)
	req.Header.Set("Authorization", "Bearer b")
	h.ServeHTTP(httptest.NewRecorder(), req)
	if got.Name != "token:1" {
		t.Errorf("principal = %+v, want token:1", got)
	}
	if _, ok := PrincipalFromContext(context.Background()); ok {
		t.Error("principal found in an unauthenticated context")
	}
}

func TestZonesCRUD(t *testing.T) {
	e := newAPI(t)
	r := e.do(t, "POST", "/api/v1/zones", map[string]any{
		"name":     "Example.COM.",
		"settings": map[string]any{"ssl_mode": "strict", "auto_certificates": false},
	}).write(t, http.StatusCreated)
	var z model.Zone
	r.decode(t, &z)
	if z.Name != "example.com" || z.Status != model.ZonePending || len(z.Nameservers) != 2 {
		t.Fatalf("zone = %+v", z)
	}
	// Omitted settings keep their defaults.
	if z.Settings.SSLMode != model.SSLStrict || z.Settings.MinTLSVersion != "1.2" || !z.Settings.WebSockets {
		t.Errorf("settings = %+v", z.Settings)
	}
	if r.header.Get("ETag") != etag(1) || r.header.Get("Location") != "/api/v1/zones/"+z.ID {
		t.Errorf("headers = %v", r.header)
	}

	zones := decodeList[model.Zone](t, e.do(t, "GET", "/api/v1/zones", nil).want(t, http.StatusOK))
	if len(zones) != 1 || zones[0].ID != z.ID {
		t.Fatalf("list = %+v", zones)
	}
	g := e.do(t, "GET", "/api/v1/zones/"+z.ID, nil).want(t, http.StatusOK)
	if g.header.Get("ETag") != etag(z.Version) {
		t.Errorf("ETag = %q", g.header.Get("ETag"))
	}

	// PATCH settings: stale If-Match, then current; omitted fields are kept.
	path := "/api/v1/zones/" + z.ID + "/settings"
	if code := e.do(t, "PATCH", path, `{"always_use_https":true}`, "If-Match", etag(z.Version+5)).
		want(t, http.StatusPreconditionFailed).errCode(t); code != "precondition_failed" {
		t.Errorf("code = %s", code)
	}
	var pz model.Zone
	pr := e.do(t, "PATCH", path, `{"always_use_https":true}`, "If-Match", etag(z.Version)).write(t, http.StatusOK)
	pr.decode(t, &pz)
	if !pz.Settings.AlwaysUseHTTPS || pz.Settings.SSLMode != model.SSLStrict || pz.Version != z.Version+1 {
		t.Errorf("patched = %+v", pz)
	}
	if pr.header.Get("ETag") != etag(pz.Version) {
		t.Errorf("ETag after PATCH = %q", pr.header.Get("ETag"))
	}
	// Unquoted If-Match and no If-Match both work too.
	e.do(t, "PATCH", path, `{"websockets":false}`, "If-Match", strconv.FormatUint(pz.Version, 10)).write(t, http.StatusOK)
	e.do(t, "PATCH", path, `{"min_tls_version":"1.3"}`).write(t, http.StatusOK)
	if code := e.do(t, "PATCH", path, `{"min_tls_version":"1.0"}`).want(t, http.StatusUnprocessableEntity).errCode(t); code != "validation_failed" {
		t.Errorf("code = %s", code)
	}
	if code := e.do(t, "PATCH", path, `{"bogus":1}`).want(t, http.StatusBadRequest).errCode(t); code != "bad_request" {
		t.Errorf("code = %s", code)
	}

	// Dev mode: force activation.
	var az model.Zone
	e.do(t, "POST", "/api/v1/zones/"+z.ID+"/activate", nil).write(t, http.StatusOK).decode(t, &az)
	if az.Status != model.ZoneActive {
		t.Errorf("status after activate = %s", az.Status)
	}
	// No delegation checker configured: activation checks are forbidden.
	if code := e.do(t, "POST", "/api/v1/zones/"+z.ID+"/activation_check", nil).want(t, http.StatusForbidden).errCode(t); code != "forbidden" {
		t.Errorf("code = %s", code)
	}

	cur := e.do(t, "GET", "/api/v1/zones/"+z.ID, nil).want(t, http.StatusOK)
	e.do(t, "DELETE", "/api/v1/zones/"+z.ID, nil, "If-Match", etag(1)).want(t, http.StatusPreconditionFailed)
	d := e.do(t, "DELETE", "/api/v1/zones/"+z.ID, nil, "If-Match", cur.header.Get("ETag")).write(t, http.StatusNoContent)
	if len(d.body) != 0 {
		t.Errorf("204 with a body: %s", d.body)
	}
	if code := e.do(t, "GET", "/api/v1/zones/"+z.ID, nil).want(t, http.StatusNotFound).errCode(t); code != "not_found" {
		t.Errorf("code = %s", code)
	}
}

func TestErrorMapping(t *testing.T) {
	e := newAPI(t)
	z := e.createZone(t, "example.com")
	zp := "/api/v1/zones/" + z.ID
	tests := []struct {
		name   string
		method string
		path   string
		body   any
		hdr    []string
		status int
		code   string
	}{
		{"malformed JSON", "POST", "/api/v1/zones", `{"name":`, nil, 400, "bad_request"},
		{"empty body", "POST", "/api/v1/zones", ``, nil, 400, "bad_request"},
		{"unknown field", "POST", "/api/v1/zones", `{"name":"a.test","nope":1}`, nil, 400, "bad_request"},
		{"trailing data", "POST", "/api/v1/zones", `{"name":"a.test"} {}`, nil, 400, "bad_request"},
		{"too large", "POST", "/api/v1/zones", `{"name":"` + strings.Repeat("a", maxBody) + `"}`, nil, 413, "too_large"},
		{"duplicate zone", "POST", "/api/v1/zones", `{"name":"EXAMPLE.com"}`, nil, 409, "already_exists"},
		{"overlapping zone", "POST", "/api/v1/zones", `{"name":"www.example.com"}`, nil, 409, "already_exists"},
		{"invalid zone", "POST", "/api/v1/zones", `{"name":"x"}`, nil, 422, "validation_failed"},
		{"invalid record", "POST", zp + "/dns_records", `{"name":"www","type":"A","content":"nope"}`, nil, 422, "validation_failed"},
		{"missing zone", "GET", "/api/v1/zones/zn_missing", nil, nil, 404, "not_found"},
		{"records of missing zone", "GET", "/api/v1/zones/zn_missing/dns_records", nil, nil, 404, "not_found"},
		{"missing record", "GET", zp + "/dns_records/rr_missing", nil, nil, 404, "not_found"},
		{"bad If-Match", "DELETE", zp, nil, []string{"If-Match", `"abc"`}, 400, "bad_request"},
		{"zero If-Match", "DELETE", zp, nil, []string{"If-Match", `"0"`}, 400, "bad_request"},
		{"method not allowed", "PUT", zp, `{}`, nil, 405, "method_not_allowed"},
		{"unknown endpoint", "GET", "/api/v1/nope", nil, nil, 404, "not_found"},
		{"unknown cert type", "POST", zp + "/certificates", `{"type":"magic"}`, nil, 422, "validation_failed"},
		{"bad wait_rev", "GET", "/api/v1/config/status?wait_rev=x", nil, nil, 400, "bad_request"},
		{"bad timeout", "GET", "/api/v1/config/status?wait_rev=1&timeout=-1s", nil, nil, 400, "bad_request"},
		{"future wait_rev", "GET", "/api/v1/config/status?wait_rev=999999", nil, nil, 422, "validation_failed"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := e.do(t, tc.method, tc.path, tc.body, tc.hdr...).want(t, tc.status)
			if code := r.errCode(t); code != tc.code {
				t.Errorf("code = %q, want %q", code, tc.code)
			}
			if ct := r.header.Get("Content-Type"); ct != "application/json" {
				t.Errorf("Content-Type = %q", ct)
			}
		})
	}
	r := e.do(t, "PUT", zp, `{}`).want(t, http.StatusMethodNotAllowed)
	if allow := r.header.Get("Allow"); allow != "DELETE, GET, HEAD" {
		t.Errorf("Allow = %q", allow)
	}
	var body struct {
		Error struct {
			Details []model.FieldError `json:"details"`
		} `json:"error"`
	}
	e.do(t, "POST", zp+"/dns_records", `{"name":"www","type":"A","content":"192.0.2.1","ttl":5}`).
		want(t, http.StatusUnprocessableEntity).decode(t, &body)
	if len(body.Error.Details) != 1 || body.Error.Details[0].Field != "ttl" {
		t.Errorf("details = %+v", body.Error.Details)
	}
}

func TestRecordsCRUD(t *testing.T) {
	e := newAPI(t)
	z := e.createZone(t, "example.com")
	base := "/api/v1/zones/" + z.ID + "/dns_records"

	var rec model.Record
	r := e.do(t, "POST", base, map[string]any{"name": "www", "type": "a", "content": "192.0.2.1", "ttl": 120, "comment": "web"}).
		write(t, http.StatusCreated)
	r.decode(t, &rec)
	if rec.Name != "www.example.com" || rec.Type != model.TypeA || rec.TTL != 120 || r.header.Get("Location") != base+"/"+rec.ID {
		t.Fatalf("record = %+v, headers %v", rec, r.header)
	}
	e.do(t, "POST", base, map[string]any{"name": "@", "type": "TXT", "content": "hello"}).write(t, http.StatusCreated)

	if got := decodeList[model.Record](t, e.do(t, "GET", base+"?type=A", nil).want(t, http.StatusOK)); len(got) != 1 || got[0].ID != rec.ID {
		t.Errorf("filtered list = %+v", got)
	}
	if got := decodeList[model.Record](t, e.do(t, "GET", base+"?name=@", nil).want(t, http.StatusOK)); len(got) != 1 || got[0].Type != model.TypeTXT {
		t.Errorf("filtered list = %+v", got)
	}

	// PATCH changes only what it names.
	var patched model.Record
	e.do(t, "PATCH", base+"/"+rec.ID, `{"content":"192.0.2.2"}`, "If-Match", etag(rec.Version)).write(t, http.StatusOK).decode(t, &patched)
	if patched.Content != "192.0.2.2" || patched.TTL != 120 || patched.Comment != "web" || patched.Name != rec.Name || patched.Version != 2 {
		t.Errorf("patched = %+v", patched)
	}
	e.do(t, "PATCH", base+"/"+rec.ID, `{"content":"192.0.2.3"}`, "If-Match", etag(1)).want(t, http.StatusPreconditionFailed)
	e.do(t, "PATCH", base+"/"+rec.ID, `{"type":"CNAME","content":"x.example.net."}`).want(t, http.StatusOK)
	e.do(t, "PATCH", base+"/"+rec.ID, `{"ttl":"long"}`).want(t, http.StatusBadRequest)

	// PUT replaces the record; fields it omits take their zero values. A
	// record read back from the API can be sent as is.
	var put model.Record
	e.do(t, "PUT", base+"/"+rec.ID, map[string]any{"name": "www", "type": "AAAA", "content": "2001:db8::1"}).
		write(t, http.StatusOK).decode(t, &put)
	if put.Type != model.TypeAAAA || put.TTL != 0 || put.Comment != "" || put.CreatedAt != rec.CreatedAt {
		t.Errorf("put = %+v", put)
	}
	put.Proxied = true
	e.do(t, "PUT", base+"/"+rec.ID, put, "If-Match", etag(put.Version)).write(t, http.StatusOK)
	e.do(t, "PUT", base+"/"+rec.ID, put, "If-Match", etag(put.Version)).want(t, http.StatusPreconditionFailed)

	other := e.createZone(t, "example.org")
	e.do(t, "GET", "/api/v1/zones/"+other.ID+"/dns_records/"+rec.ID, nil).want(t, http.StatusNotFound)
	e.do(t, "DELETE", base+"/"+rec.ID, nil).write(t, http.StatusNoContent)
	e.do(t, "GET", base+"/"+rec.ID, nil).want(t, http.StatusNotFound)
}

func TestRoutesAndPools(t *testing.T) {
	e := newAPI(t)
	z := e.createZone(t, "example.com")
	var p model.Pool
	e.do(t, "POST", "/api/v1/pools", map[string]any{
		"name":    "web",
		"origins": []map[string]any{{"name": "a", "address": "192.0.2.1"}, {"name": "b", "address": "192.0.2.2", "weight": 3}},
	}).write(t, http.StatusCreated).decode(t, &p)
	if p.Strategy != model.LBRoundRobin || len(p.Origins) != 2 {
		t.Fatalf("pool = %+v", p)
	}
	e.do(t, "POST", "/api/v1/pools", map[string]any{"name": "bad", "origins": []any{}}).want(t, http.StatusUnprocessableEntity)

	routes := "/api/v1/zones/" + z.ID + "/routes"
	var rt model.Route
	e.do(t, "POST", routes, map[string]any{"host": "www.example.com", "pools": []string{p.ID}}).write(t, http.StatusCreated).decode(t, &rt)
	if rt.PathPrefix != "/" || rt.ZoneID != z.ID {
		t.Errorf("route = %+v", rt)
	}
	e.do(t, "POST", routes, map[string]any{"host": "www.example.com", "pools": []string{"pl_missing"}}).want(t, http.StatusUnprocessableEntity)
	if got := decodeList[model.Route](t, e.do(t, "GET", routes, nil).want(t, http.StatusOK)); len(got) != 1 {
		t.Errorf("routes = %+v", got)
	}
	var put model.Route
	e.do(t, "PUT", routes+"/"+rt.ID, map[string]any{"host": "*.example.com", "path_prefix": "/api", "pools": []string{p.ID}}, "If-Match", etag(rt.Version)).
		write(t, http.StatusOK).decode(t, &put)
	if put.Host != "*.example.com" || put.PathPrefix != "/api" || put.Version != 2 {
		t.Errorf("put = %+v", put)
	}
	e.do(t, "GET", routes+"/"+rt.ID, nil).want(t, http.StatusOK)

	if code := e.do(t, "DELETE", "/api/v1/pools/"+p.ID, nil).want(t, http.StatusConflict).errCode(t); code != "in_use" {
		t.Errorf("code = %s", code)
	}
	e.do(t, "PUT", "/api/v1/pools/"+p.ID, map[string]any{"name": "web2", "origins": []map[string]any{{"name": "a", "address": "192.0.2.9"}}}).
		write(t, http.StatusOK)

	if err := e.hub.Report(context.Background(), configsync.Status{EdgeID: "edge-1", Unhealthy: []string{p.ID + "/a"}}); err != nil {
		t.Fatal(err)
	}
	health := decodeList[control.OriginHealth](t, e.do(t, "GET", "/api/v1/pools/"+p.ID+"/health", nil).want(t, http.StatusOK))
	if len(health) != 1 || health[0].Healthy || len(health[0].UnhealthyOn) != 1 || health[0].UnhealthyOn[0] != "edge-1" {
		t.Errorf("health = %+v", health)
	}

	e.do(t, "DELETE", routes+"/"+rt.ID, nil).write(t, http.StatusNoContent)
	e.do(t, "DELETE", "/api/v1/pools/"+p.ID, nil).write(t, http.StatusNoContent)
	if got := decodeList[model.Pool](t, e.do(t, "GET", "/api/v1/pools", nil).want(t, http.StatusOK)); len(got) != 0 {
		t.Errorf("pools left: %+v", got)
	}
}

func TestCertificates(t *testing.T) {
	e := newAPI(t)
	z := e.createZone(t, "example.com")
	base := "/api/v1/zones/" + z.ID + "/certificates"
	noKey := func(t *testing.T, r *response) {
		t.Helper()
		if bytes.Contains(r.body, []byte("key_pem")) || bytes.Contains(r.body, []byte("PRIVATE KEY")) {
			t.Fatalf("response leaks the private key: %s", r.body)
		}
	}

	var mc model.Certificate
	r := e.do(t, "POST", base, map[string]any{"type": "managed", "hostnames": []string{"example.com", "*.example.com"}}).write(t, http.StatusCreated)
	r.decode(t, &mc)
	noKey(t, r)
	if mc.Source != model.CertManaged || mc.Issuer != "devca" {
		t.Fatalf("managed cert = %+v", mc)
	}
	// The certificate manager issues it from the dev CA.
	deadline := time.Now().Add(5 * time.Second)
	for {
		g := e.do(t, "GET", base+"/"+mc.ID, nil).want(t, http.StatusOK)
		noKey(t, g)
		g.decode(t, &mc)
		if mc.Status == model.CertActive {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("certificate not issued: %+v", mc)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if mc.ChainPEM == "" || mc.SHA256 == "" {
		t.Errorf("issued cert = %+v", mc)
	}
	e.do(t, "POST", base+"/"+mc.ID+"/renew", nil).write(t, http.StatusOK)

	// Upload a certificate signed by another CA.
	key, err := certs.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	iss, err := e.ca.Issue(context.Background(), certs.IssueRequest{Hostnames: []string{"www.example.com"}, Key: key})
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, _ := certs.EncodeKeyPEM(key)
	chainPEM := string(certs.EncodeChainPEM(iss.ChainDER))
	var uc model.Certificate
	r = e.do(t, "POST", base, map[string]any{"type": "uploaded", "chain_pem": chainPEM, "key_pem": string(keyPEM)}).write(t, http.StatusCreated)
	r.decode(t, &uc)
	noKey(t, r)
	if uc.Source != model.CertUploaded || uc.Status != model.CertActive || len(uc.Hostnames) != 1 {
		t.Errorf("uploaded cert = %+v", uc)
	}
	list := e.do(t, "GET", base, nil).want(t, http.StatusOK)
	noKey(t, list)
	if got := decodeList[model.Certificate](t, list); len(got) != 2 {
		t.Errorf("certs = %d, want 2", len(got))
	}

	e.do(t, "POST", base+"/"+uc.ID+"/renew", nil).want(t, http.StatusUnprocessableEntity)
	e.do(t, "POST", base, map[string]any{"type": "managed", "hostnames": []string{"a.example.com"}, "key_pem": "x"}).want(t, http.StatusUnprocessableEntity)
	e.do(t, "POST", base, map[string]any{"type": "uploaded", "hostnames": []string{"a.example.com"}, "chain_pem": chainPEM, "key_pem": string(keyPEM)}).want(t, http.StatusUnprocessableEntity)
	e.do(t, "POST", base, map[string]any{"type": "uploaded", "chain_pem": chainPEM, "key_pem": "garbage"}).want(t, http.StatusUnprocessableEntity)
	e.do(t, "POST", base, map[string]any{"type": "managed", "hostnames": []string{"www.example.net"}}).want(t, http.StatusUnprocessableEntity)

	e.do(t, "DELETE", base+"/"+uc.ID, nil, "If-Match", etag(uc.Version+1)).want(t, http.StatusPreconditionFailed)
	e.do(t, "DELETE", base+"/"+uc.ID, nil, "If-Match", etag(uc.Version)).write(t, http.StatusNoContent)
	e.do(t, "GET", base+"/"+uc.ID, nil).want(t, http.StatusNotFound)
}

func TestConfigStatusWait(t *testing.T) {
	e := newAPI(t)
	r := e.do(t, "POST", "/api/v1/zones", `{"name":"example.com"}`).write(t, http.StatusCreated)
	rev := r.rev(t)
	var st control.ConfigStatus
	e.do(t, "GET", fmt.Sprintf("/api/v1/config/status?wait_rev=%d&timeout=5s", rev), nil).want(t, http.StatusOK).decode(t, &st)
	if st.PublishedRev < rev || st.StoreRev < rev || st.Epoch == "" || st.Digest == "" || st.Edges == nil {
		t.Errorf("status = %+v", st)
	}

	// A live edge that never applies the revision makes the wait time out.
	if err := e.hub.Report(context.Background(), configsync.Status{EdgeID: "slow-edge"}); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if code := e.do(t, "GET", fmt.Sprintf("/api/v1/config/status?wait_rev=%d&timeout=50ms", rev), nil).
		want(t, http.StatusGatewayTimeout).errCode(t); code != "timeout" {
		t.Errorf("code = %s", code)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("wait took %v despite timeout=50ms", d)
	}
	// Without wait_rev the status is returned at once.
	e.do(t, "GET", "/api/v1/config/status", nil).want(t, http.StatusOK).decode(t, &st)
	if len(st.Edges) != 1 || st.Edges[0].EdgeID != "slow-edge" {
		t.Errorf("edges = %+v", st.Edges)
	}
}

func TestEdgePollMounted(t *testing.T) {
	e := newAPI(t)
	deadline := time.Now().Add(5 * time.Second)
	for e.hub.Current() == nil {
		if time.Now().After(deadline) {
			t.Fatal("nothing published")
		}
		time.Sleep(5 * time.Millisecond)
	}
	// The edge endpoint does not take the admin token; the Hub has its own.
	r := e.doAuth(t, "", "POST", configsync.PollPath, `{"edge_id":"edge-1","have":{"epoch":"","rev":0},"wait_ms":0}`)
	r.want(t, http.StatusOK)
	if r.header.Get("X-Config-Epoch") != e.store.Epoch() {
		t.Errorf("headers = %v", r.header)
	}
	e.doAuth(t, "", "GET", configsync.PollPath, nil).want(t, http.StatusMethodNotAllowed)
}

func TestIfMatch(t *testing.T) {
	tests := []struct {
		in      string
		want    uint64
		wantErr bool
	}{
		{"", 0, false},
		{"*", 0, false},
		{`"7"`, 7, false},
		{"7", 7, false},
		{`W/"7"`, 7, false},
		{` "12" `, 12, false},
		{`"0"`, 0, true},
		{`"x"`, 0, true},
		{`"-1"`, 0, true},
		{`"7`, 0, true},
	}
	for _, tc := range tests {
		t.Run(tc.in, func(t *testing.T) {
			r := httptest.NewRequest("DELETE", "/", nil)
			r.Header.Set("If-Match", tc.in)
			got, err := ifMatch(r)
			if (err != nil) != tc.wantErr || got != tc.want {
				t.Errorf("ifMatch(%q) = %d, %v", tc.in, got, err)
			}
		})
	}
}

func TestNilService(t *testing.T) {
	srv := httptest.NewServer(New(Options{Tokens: []string{testToken}, Logger: quietLogger()}))
	defer srv.Close()
	req, _ := http.NewRequest("GET", srv.URL+"/api/v1/zones", nil)
	req.Header.Set("Authorization", "Bearer "+testToken)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want 503", resp.StatusCode)
	}
}
