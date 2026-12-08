package testenv

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/Praximations/cloudflare/internal/model"
)

// maxResponseBytes bounds an API answer read by Do.
const maxResponseBytes = 16 << 20

// Response is an API answer.
type Response struct {
	Status int
	Header http.Header
	Body   []byte
	// Rev is the X-Config-Revision header of a write (0 if absent).
	Rev uint64
}

// Decode decodes the JSON body into v; it fails the test on an error.
func (r *Response) Decode(t testing.TB, v any) {
	t.Helper()
	if err := json.Unmarshal(r.Body, v); err != nil {
		t.Fatalf("testenv: decode %s: %v", r.Body, err)
	}
}

// Do sends a request to the API with the admin token. path starts with
// /api/v1/ (or /healthz); body, if not nil, is sent as JSON (a []byte or a
// string as is). Any answer is returned; a transport failure fails the
// test.
func (env *Env) Do(method, path string, body any) *Response {
	env.t.Helper()
	var rd io.Reader
	switch b := body.(type) {
	case nil:
	case []byte:
		rd = bytes.NewReader(b)
	case string:
		rd = bytes.NewReader([]byte(b))
	default:
		raw, err := json.Marshal(b)
		if err != nil {
			env.t.Fatalf("testenv: encode the body of %s %s: %v", method, path, err)
		}
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, env.URL+path, rd)
	if err != nil {
		env.t.Fatalf("testenv: %s %s: %v", method, path, err)
	}
	req.Header.Set("Authorization", "Bearer "+env.AdminToken)
	if rd != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := env.api.Do(req)
	if err != nil {
		env.t.Fatalf("testenv: %s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		env.t.Fatalf("testenv: %s %s: read the answer: %v", method, path, err)
	}
	rev, _ := strconv.ParseUint(resp.Header.Get("X-Config-Revision"), 10, 64)
	return &Response{Status: resp.StatusCode, Header: resp.Header, Body: raw, Rev: rev}
}

// Call sends a request that must succeed (2xx), decodes the answer into
// out unless it is nil, and returns the X-Config-Revision of a write.
func (env *Env) Call(method, path string, body, out any) uint64 {
	env.t.Helper()
	r := env.Do(method, path, body)
	if r.Status < 200 || r.Status > 299 {
		env.t.Fatalf("testenv: %s %s: %d %s", method, path, r.Status, r.Body)
	}
	if out != nil {
		r.Decode(env.t, out)
	}
	return r.Rev
}

// CreateZone creates zone name. settings, if not nil, changes the default
// settings it names (e.g. {"ssl_mode": "flexible"} for origins that speak
// plain HTTP: the default, "full", talks HTTPS to origins). It returns the
// zone and the revision.
func (env *Env) CreateZone(name string, settings map[string]any) (*model.Zone, uint64) {
	env.t.Helper()
	body := map[string]any{"name": name}
	if settings != nil {
		body["settings"] = settings
	}
	var z model.Zone
	rev := env.Call("POST", "/api/v1/zones", body, &z)
	return &z, rev
}

// CreateRecord creates r in the zone (its name may be relative, "@" is the
// apex).
func (env *Env) CreateRecord(zoneID string, r model.Record) (*model.Record, uint64) {
	env.t.Helper()
	var out model.Record
	rev := env.Call("POST", "/api/v1/zones/"+zoneID+"/dns_records", r, &out)
	return &out, rev
}

// CreatePool creates p.
func (env *Env) CreatePool(p model.Pool) (*model.Pool, uint64) {
	env.t.Helper()
	var out model.Pool
	rev := env.Call("POST", "/api/v1/pools", p, &out)
	return &out, rev
}

// UpdatePool replaces pool p.ID with p.
func (env *Env) UpdatePool(p model.Pool) (*model.Pool, uint64) {
	env.t.Helper()
	var out model.Pool
	rev := env.Call("PUT", "/api/v1/pools/"+p.ID, p, &out)
	return &out, rev
}

// CreateRoute creates r in the zone.
func (env *Env) CreateRoute(zoneID string, r model.Route) (*model.Route, uint64) {
	env.t.Helper()
	var out model.Route
	rev := env.Call("POST", "/api/v1/zones/"+zoneID+"/routes", r, &out)
	return &out, rev
}

// WaitCertificate waits until the zone has an active certificate covering
// host (exactly or by wildcard) and every edge runs the revision that
// stored it; it returns the certificate.
func (env *Env) WaitCertificate(zoneID, host string) *model.Certificate {
	env.t.Helper()
	var found *model.Certificate
	env.Eventually("an active certificate for "+host, func() error {
		var list struct {
			Items []*model.Certificate `json:"items"`
		}
		env.Call("GET", "/api/v1/zones/"+zoneID+"/certificates", nil, &list)
		for _, c := range list.Items {
			if c.Status == model.CertActive && covers(c.Hostnames, host) {
				found = c
				return nil
			}
		}
		return fmt.Errorf("certificates: %d, none active for %s", len(list.Items), host)
	})
	env.WaitApplied(uint64(found.ModRev))
	return found
}

// covers reports whether one of names (exact or "*." wildcards) covers host.
func covers(names []string, host string) bool {
	_, parent, _ := strings.Cut(host, ".")
	for _, n := range names {
		if n == host || (parent != "" && n == "*."+parent) {
			return true
		}
	}
	return false
}
