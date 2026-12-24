package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/Praximations/cloudflare/internal/compile"
	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/store"
)

// hstsZoneResponse decodes a zone response with its warnings and the raw
// settings.hsts object.
type hstsZoneResponse struct {
	model.Zone
	Warnings []control.ZoneWarning `json:"warnings"`
}

func hstsWarningKinds(ws []control.ZoneWarning) []string {
	var out []string
	for _, w := range ws {
		out = append(out, w.Kind)
	}
	return out
}

// rawHSTS returns the settings.hsts object of a zone response as sent.
func rawHSTS(t *testing.T, r *response) string {
	t.Helper()
	var body struct {
		Settings struct {
			HSTS json.RawMessage `json:"hsts"`
		} `json:"settings"`
	}
	r.decode(t, &body)
	return string(body.Settings.HSTS)
}

// errFields returns the fields of a validation error response.
func errFields(t *testing.T, r *response) []string {
	t.Helper()
	var body struct {
		Error struct {
			Details []model.FieldError `json:"details"`
		} `json:"error"`
	}
	r.decode(t, &body)
	var out []string
	for _, d := range body.Error.Details {
		out = append(out, d.Field)
	}
	return out
}

// TestHSTSZoneAPI: a zone editor sets settings.hsts through PATCH on a
// control plane with -zone-hsts=false; the answers carry the stored policy
// and the warnings, invalid policies are 422 on the right field.
func TestHSTSZoneAPI(t *testing.T) {
	e := newAuthEnv(t)
	path := "/api/v1/zones/" + e.a.ID
	settings := path + "/settings"

	// Before: the default, disabled, and no warnings on ssl_mode strict.
	r := e.as(t, sEditor, "PATCH", settings, `{"ssl_mode":"strict"}`).write(t, http.StatusOK)
	if got, want := rawHSTS(t, r), `{"enabled":false,"max_age":31536000,"include_subdomains":false,"preload":false}`; got != want {
		t.Fatalf("default settings.hsts %s, want %s", got, want)
	}
	if strings.Contains(string(r.body), `"warnings"`) {
		t.Fatalf("warnings without HSTS: %s", r.body)
	}

	// Enable with the defaults: stored as one year; the platform does not
	// publish it, and there is no redirect to HTTPS.
	r = e.as(t, sEditor, "PATCH", settings, `{"hsts":{"enabled":true}}`).write(t, http.StatusOK)
	if got, want := rawHSTS(t, r), `{"enabled":true,"max_age":31536000,"include_subdomains":false,"preload":false}`; got != want {
		t.Fatalf("settings.hsts %s, want %s", got, want)
	}
	var zr hstsZoneResponse
	r.decode(t, &zr)
	wantKinds := []string{control.WarnHSTSNotPublished, control.WarnHSTSNoRedirect}
	if got := hstsWarningKinds(zr.Warnings); !slices.Equal(got, wantKinds) {
		t.Fatalf("PATCH warnings %v, want %v", got, wantKinds)
	}
	if zr.Warnings[0].Field != "settings.hsts.enabled" || zr.Warnings[1].Field != "settings.always_use_https" {
		t.Fatalf("warning fields %+v", zr.Warnings)
	}
	for _, tok := range []string{sEditor, sScoped} { // the zone's editor and its scoped viewer
		var g hstsZoneResponse
		e.as(t, tok, "GET", path, nil).want(t, http.StatusOK).decode(t, &g)
		if got := hstsWarningKinds(g.Warnings); !slices.Equal(got, wantKinds) {
			t.Fatalf("GET warnings %v, want %v", got, wantKinds)
		}
	}

	// include_subdomains and preload with a name that is not proxied.
	e.as(t, sEditor, "POST", path+"/dns_records", map[string]any{"name": "mail", "type": "A", "content": "192.0.2.25"}).
		write(t, http.StatusCreated)
	r = e.as(t, sEditor, "PATCH", settings,
		`{"always_use_https":true,"hsts":{"max_age":63072000,"include_subdomains":true,"preload":true}}`).write(t, http.StatusOK)
	if got, want := rawHSTS(t, r), `{"enabled":true,"max_age":63072000,"include_subdomains":true,"preload":true}`; got != want {
		t.Fatalf("settings.hsts %s, want %s", got, want)
	}
	zr = hstsZoneResponse{}
	r.decode(t, &zr)
	wantKinds = []string{control.WarnHSTSNotPublished, control.WarnHSTSSubdomains, control.WarnHSTSPreload}
	if got := hstsWarningKinds(zr.Warnings); !slices.Equal(got, wantKinds) {
		t.Fatalf("warnings %v, want %v", got, wantKinds)
	}
	if !strings.Contains(zr.Warnings[1].Message, "mail.a.test (not proxied)") {
		t.Fatalf("subdomain warning %q does not name mail.a.test", zr.Warnings[1].Message)
	}

	// Invalid: 422 on the field; the stored policy is unchanged.
	for _, tc := range []struct {
		body, field string
	}{
		{`{"hsts":{"max_age":-1}}`, "settings.hsts.max_age"},
		{`{"hsts":{"max_age":63072001}}`, "settings.hsts.max_age"},
		{`{"hsts":{"include_subdomains":false}}`, "settings.hsts.preload"},
		{`{"hsts":{"max_age":86400}}`, "settings.hsts.preload"},
		{`{"ssl_mode":"off"}`, "settings.hsts.enabled"},
	} {
		r := e.as(t, sEditor, "PATCH", settings, tc.body).want(t, http.StatusUnprocessableEntity)
		if code := r.errCode(t); code != "validation_failed" {
			t.Errorf("%s: code %s", tc.body, code)
		}
		if got := errFields(t, r); !slices.Contains(got, tc.field) {
			t.Errorf("%s: fields %v, want %s", tc.body, got, tc.field)
		}
	}
	if code := e.as(t, sEditor, "PATCH", settings, `{"hsts":{"max_age":300,"bogus":true}}`).
		want(t, http.StatusBadRequest).errCode(t); code != "bad_request" {
		t.Errorf("unknown key under hsts: code %s", code)
	}
	if got, want := rawHSTS(t, e.as(t, sEditor, "GET", path, nil).want(t, http.StatusOK)),
		`{"enabled":true,"max_age":63072000,"include_subdomains":true,"preload":true}`; got != want {
		t.Fatalf("after the refused writes settings.hsts %s, want %s", got, want)
	}

	// Withdrawal is one PATCH: enabled with max_age 0 (browsers forget the
	// policy). No subdomain warning at max_age 0.
	r = e.as(t, sEditor, "PATCH", settings, `{"hsts":{"enabled":true,"max_age":0,"include_subdomains":false,"preload":false}}`).
		write(t, http.StatusOK)
	if got, want := rawHSTS(t, r), `{"enabled":true,"max_age":0,"include_subdomains":false,"preload":false}`; got != want {
		t.Fatalf("withdrawal settings.hsts %s, want %s", got, want)
	}
	zr = hstsZoneResponse{}
	r.decode(t, &zr)
	if got := hstsWarningKinds(zr.Warnings); !slices.Equal(got, []string{control.WarnHSTSNotPublished}) {
		t.Fatalf("withdrawal warnings %v", got)
	}
	// Disabled with max_age 0 is the zero policy: it is stored as the
	// default (a later {"enabled":true} must not publish max-age=0).
	r = e.as(t, sEditor, "PATCH", settings, `{"hsts":{"enabled":false,"max_age":0}}`).write(t, http.StatusOK)
	if got, want := rawHSTS(t, r), `{"enabled":false,"max_age":31536000,"include_subdomains":false,"preload":false}`; got != want {
		t.Fatalf("disabled max_age 0 stored as %s, want %s", got, want)
	}
	// Disabled HSTS does not block ssl_mode off.
	e.as(t, sEditor, "PATCH", settings, `{"ssl_mode":"off","always_use_https":false}`).write(t, http.StatusOK)
	// The other zone is not the editor's.
	e.as(t, sEditor, "PATCH", "/api/v1/zones/"+e.b.ID+"/settings", `{"hsts":{"enabled":true}}`).want(t, http.StatusForbidden)
}

// TestHSTSCreateZoneWarnings: POST /zones answers the hsts warnings only;
// a create without HSTS answers the bare zone as before.
func TestHSTSCreateZoneWarnings(t *testing.T) {
	e := newAPI(t)
	r := e.do(t, "POST", "/api/v1/zones", map[string]any{"name": "plain.test", "settings": map[string]any{"auto_certificates": false}}).
		write(t, http.StatusCreated)
	if strings.Contains(string(r.body), `"warnings"`) {
		t.Fatalf("a create without HSTS answers warnings (ssl_mode full must not add origin_unverified here): %s", r.body)
	}
	r = e.do(t, "POST", "/api/v1/zones", map[string]any{"name": "pre.test", "settings": map[string]any{
		"auto_certificates": false, "always_use_https": true,
		"hsts": map[string]any{"enabled": true, "include_subdomains": true, "preload": true},
	}}).write(t, http.StatusCreated)
	var zr hstsZoneResponse
	r.decode(t, &zr)
	if want := []string{control.WarnHSTSNotPublished, control.WarnHSTSPreload}; !slices.Equal(hstsWarningKinds(zr.Warnings), want) {
		t.Fatalf("create warnings %+v, want %v", zr.Warnings, want)
	}
	if got, want := rawHSTS(t, r), `{"enabled":true,"max_age":31536000,"include_subdomains":true,"preload":true}`; got != want {
		t.Fatalf("created settings.hsts %s, want %s", got, want)
	}
	// Invalid at create: 422 on the field.
	r = e.do(t, "POST", "/api/v1/zones", map[string]any{"name": "bad.test", "settings": map[string]any{
		"hsts": map[string]any{"enabled": true, "preload": true},
	}}).want(t, http.StatusUnprocessableEntity)
	if got := errFields(t, r); !slices.Contains(got, "settings.hsts.preload") {
		t.Fatalf("fields %v", got)
	}
}

// newAPIZoneHSTS is a control plane that publishes HSTS behind the API
// (no background loops: the zone settings routes do not need them).
func newAPIZoneHSTS(t *testing.T) *apiEnv {
	t.Helper()
	st := store.NewMemory()
	hub := configsync.NewHub(configsync.HubOptions{Logger: quietLogger()})
	svc, err := control.New(control.Options{
		Store: st, Hub: hub, Platform: compile.Platform{Zone: "platform.test", ZoneHSTS: true}, Logger: quietLogger(),
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(New(Options{Service: svc, Hub: hub, Tokens: []string{testToken}, Logger: quietLogger()}))
	t.Cleanup(func() {
		srv.Close()
		st.Close()
	})
	return &apiEnv{srv: srv, svc: svc, hub: hub, store: st}
}

// patchHSTS sends a settings PATCH and returns its warnings and the
// stored settings.hsts.
func patchHSTS(t *testing.T, e *apiEnv, zoneID, body string) ([]control.ZoneWarning, string) {
	t.Helper()
	r := e.do(t, "PATCH", "/api/v1/zones/"+zoneID+"/settings", body).write(t, http.StatusOK)
	var zr hstsZoneResponse
	r.decode(t, &zr)
	return zr.Warnings, rawHSTS(t, r)
}

func withdrawnWarning(ws []control.ZoneWarning) *control.ZoneWarning {
	for i := range ws {
		if ws[i].Kind == control.WarnHSTSWithdrawn {
			return &ws[i]
		}
	}
	return nil
}

// TestHSTSWithdrawalWarning: on a control plane that publishes HSTS, a
// PATCH that disables a policy with a max_age above 0 (also together with
// ssl_mode off, which the edge then refuses HTTPS for) or drops its
// include_subdomains answers hsts_withdrawn; the withdrawal that reaches
// browsers (enabled with max_age 0) and the disable after it do not. A
// GET never answers it, and with -zone-hsts=false nothing warns.
func TestHSTSWithdrawalWarning(t *testing.T) {
	e := newAPIZoneHSTS(t)
	z := e.createZone(t, "w.test")
	enable := `{"ssl_mode":"strict","always_use_https":true,"hsts":{"enabled":true,"max_age":31536000,"include_subdomains":true}}`
	if ws, _ := patchHSTS(t, e, z.ID, enable); withdrawnWarning(ws) != nil {
		t.Fatalf("enabling answers %+v", ws)
	}

	// Narrowed: include_subdomains dropped while max_age stays.
	ws, hsts := patchHSTS(t, e, z.ID, `{"hsts":{"include_subdomains":false}}`)
	if w := withdrawnWarning(ws); w == nil || w.Field != "settings.hsts.include_subdomains" {
		t.Fatalf("narrowing (%s) answers %+v, want %s on settings.hsts.include_subdomains", hsts, ws, control.WarnHSTSWithdrawn)
	}
	if ws := hstsGetWarnings(t, e, z.ID); withdrawnWarning(ws) != nil {
		t.Fatalf("GET answers %+v", ws)
	}

	// Disabled together with ssl_mode off: 200 (the tenant may), but warned.
	patchHSTS(t, e, z.ID, enable)
	ws, hsts = patchHSTS(t, e, z.ID, `{"always_use_https":false,"hsts":{"enabled":false},"ssl_mode":"off"}`)
	w := withdrawnWarning(ws)
	if w == nil || w.Field != "settings.hsts.enabled" ||
		!strings.Contains(w.Message, "31536000 seconds") || !strings.Contains(w.Message, "with ssl_mode off the edge refuses HTTPS") {
		t.Fatalf("disabling with ssl_mode off (%s) answers %+v", hsts, ws)
	}

	// The safe withdrawal: enabled with max_age 0, then disabled. Neither warns.
	patchHSTS(t, e, z.ID, enable)
	for _, body := range []string{
		`{"hsts":{"enabled":true,"max_age":0,"include_subdomains":false}}`,
		`{"hsts":{"enabled":false}}`,
	} {
		if ws, hsts := patchHSTS(t, e, z.ID, body); withdrawnWarning(ws) != nil {
			t.Fatalf("%s (%s) answers %+v", body, hsts, ws)
		}
	}

	// With -zone-hsts=false the policy is never sent: no hsts_withdrawn.
	off := newAPI(t)
	zo := off.createZone(t, "off.test")
	patchHSTS(t, off, zo.ID, enable)
	if ws, _ := patchHSTS(t, off, zo.ID, `{"hsts":{"enabled":false}}`); withdrawnWarning(ws) != nil {
		t.Fatalf("with -zone-hsts=false disabling answers %+v", ws)
	}
}

func hstsGetWarnings(t *testing.T, e *apiEnv, zoneID string) []control.ZoneWarning {
	t.Helper()
	var zr hstsZoneResponse
	e.do(t, "GET", "/api/v1/zones/"+zoneID, nil).want(t, http.StatusOK).decode(t, &zr)
	return zr.Warnings
}
