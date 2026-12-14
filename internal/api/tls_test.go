package api

import (
	"crypto/tls"
	"net/http"
	"path/filepath"
	"testing"

	"github.com/Praximations/cloudflare/internal/tlskex"
)

// TestGetTLS: GET /api/v1/tls serves the key-exchange monitor's snapshot
// to a global reader; a zone-scoped token is refused, and without a
// monitor the endpoint answers 404.
func TestGetTLS(t *testing.T) {
	e := newAPI(t)
	za := e.createZone(t, "a.test")
	path := writeTokenFile(t, filepath.Join(t.TempDir(), "tokens"),
		tokDef{name: "viewer", secret: sViewer, role: RoleViewer},
		tokDef{name: "viewer-a", secret: sScoped, role: RoleViewer, zones: []string{za.ID}})
	store, err := NewTokenStore([]string{path}, 0, nil, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	mon := tlskex.NewMonitor(nil)
	mon.Record(tlskex.PathControlServer, tlskex.Result{Version: tls.VersionTLS13, Group: tls.X25519MLKEM768})
	mon.Record(tlskex.PathControlServer, tlskex.Result{Version: tls.VersionTLS13, Group: tls.X25519})
	mon.SetSelfTest(nil)
	api := e.withOptions(t, Options{Tokens: []string{testToken}, TokenStore: store, TLSKex: mon})

	var got tlskex.Report
	api.as(t, sViewer, "GET", "/api/v1/tls", nil).want(t, http.StatusOK).decode(t, &got)
	cs := got.Paths[tlskex.PathControlServer]
	if !got.SelfTest.Ran || !got.SelfTest.OK || cs.Total != 2 || cs.Hybrid != 1 ||
		cs.Counts[tlskex.LabelX25519MLKEM768] != 1 || cs.Counts[tlskex.LabelX25519] != 1 || cs.Last.Label != tlskex.LabelX25519 {
		t.Errorf("report = %+v", got)
	}
	api.as(t, sScoped, "GET", "/api/v1/tls", nil).want(t, http.StatusForbidden)
	api.as(t, sViewer, "POST", "/api/v1/tls", nil).want(t, http.StatusMethodNotAllowed)

	none := e.withOptions(t, Options{Tokens: []string{testToken}})
	if code := none.do(t, "GET", "/api/v1/tls", nil).want(t, http.StatusNotFound).errCode(t); code != "not_configured" {
		t.Errorf("code = %q", code)
	}
}
