package api

import (
	"bytes"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/store"
)

// TestDevCAEndpoint checks GET /api/v1/dev_ca: the dev CA certificate as
// PEM (never its key) behind the admin token, and 404 when the control
// plane has no dev CA.
func TestDevCAEndpoint(t *testing.T) {
	e := newAPI(t)
	r := e.do(t, "GET", "/api/v1/dev_ca", nil).want(t, http.StatusOK)
	if ct := r.header.Get("Content-Type"); ct != "application/x-pem-file" {
		t.Fatalf("Content-Type = %q", ct)
	}
	if !bytes.Equal(r.body, e.ca.CertPEM()) {
		t.Fatalf("body is not the dev CA certificate:\n%s", r.body)
	}
	if block, rest := pem.Decode(r.body); block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		t.Fatalf("body is not exactly one PEM certificate:\n%s", r.body)
	}
	if bytes.Contains(r.body, []byte("PRIVATE KEY")) {
		t.Fatal("the dev CA key leaked")
	}
	if h := e.do(t, "HEAD", "/api/v1/dev_ca", nil).want(t, http.StatusOK); len(h.body) != 0 {
		t.Fatalf("HEAD has a body: %q", h.body)
	}
	e.doAuth(t, "", "GET", "/api/v1/dev_ca", nil).want(t, http.StatusUnauthorized)
	e.doAuth(t, "Bearer wrong", "GET", "/api/v1/dev_ca", nil).want(t, http.StatusUnauthorized)
	e.do(t, "POST", "/api/v1/dev_ca", nil).want(t, http.StatusMethodNotAllowed)

	// Without -dev-ca there is nothing to serve.
	st := store.NewMemory()
	t.Cleanup(func() { st.Close() })
	svc, err := control.New(control.Options{Store: st, Hub: configsync.NewHub(configsync.HubOptions{Logger: quietLogger()}), Logger: quietLogger()})
	if err != nil {
		t.Fatal(err)
	}
	h := New(Options{Service: svc, Tokens: []string{testToken}, Logger: quietLogger()})
	req := httptest.NewRequest("GET", "/api/v1/dev_ca", nil)
	req.Header.Set("Authorization", "Bearer "+testToken)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	resp := &response{status: rec.Code, header: rec.Header(), body: rec.Body.Bytes()}
	if code := resp.want(t, http.StatusNotFound).errCode(t); code != "not_configured" {
		t.Fatalf("code = %q, want not_configured", code)
	}
}
