package api

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/store"
)

// TestConfigStatusShowsFailingCertificates: GET /api/v1/config/status
// lists a managed certificate whose issuance keeps failing, with its last
// error, and drops it once the failures stop.
func TestConfigStatusShowsFailingCertificates(t *testing.T) {
	e := newAPI(t)
	z := e.createZone(t, "example.com")
	base := "/api/v1/zones/" + z.ID + "/certificates"
	var mc model.Certificate
	e.do(t, "POST", base, map[string]any{"type": "managed", "hostnames": []string{"www.example.com"}}).write(t, http.StatusCreated).decode(t, &mc)
	// Let the dev CA issue it, so the certificate manager leaves it alone.
	deadline := time.Now().Add(5 * time.Second)
	for {
		var got model.Certificate
		e.do(t, "GET", base+"/"+mc.ID, nil).want(t, http.StatusOK).decode(t, &got)
		if got.Status == model.CertActive {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("certificate not issued: %+v", got)
		}
		time.Sleep(10 * time.Millisecond)
	}
	// The control plane signs nothing here: its unsigned_config warning
	// shows at all times, edges or not (signing.go); the certificate
	// warnings are the others.
	status := func() []string {
		t.Helper()
		var st control.ConfigStatus
		e.do(t, "GET", "/api/v1/config/status", nil).want(t, http.StatusOK).decode(t, &st)
		ws := slices.DeleteFunc(slices.Clone(st.Warnings), func(w string) bool { return strings.HasSuffix(w, "(unsigned_config)") })
		if len(ws) != len(st.Warnings)-1 {
			t.Fatalf("warnings %q, want exactly one unsigned_config warning", st.Warnings)
		}
		return ws
	}
	if ws := status(); len(ws) != 0 {
		t.Fatalf("warnings before any failure: %q", ws)
	}

	// Its renewal keeps failing (as the certificate manager records it:
	// attempts in a row, last error, next try).
	setAttempts := func(n int, lastErr string) {
		t.Helper()
		_, err := e.store.Update(context.Background(), func(tx store.Tx) error {
			c, err := store.Get[*model.Certificate](tx, model.KindCertificate, mc.ID)
			if err != nil {
				return err
			}
			c.Attempts, c.LastError, c.NextTry = n, lastErr, time.Now().Add(time.Hour)
			return store.Update(tx, model.KindCertificate, c)
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	const acmeErr = "urn:ietf:params:acme:error:rateLimited: too many certificates already issued"
	setAttempts(3, acmeErr)
	ws := status()
	if len(ws) != 1 {
		t.Fatalf("warnings %q, want the failing certificate", ws)
	}
	for _, part := range []string{mc.ID, "www.example.com", "example.com", "failed 3 times", acmeErr} {
		if !strings.Contains(ws[0], part) {
			t.Errorf("warning %q lacks %q", ws[0], part)
		}
	}

	setAttempts(0, "")
	if ws := status(); len(ws) != 0 {
		t.Errorf("warnings once the failures stopped: %q", ws)
	}
}
