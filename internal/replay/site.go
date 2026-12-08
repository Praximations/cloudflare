package replay

import (
	"maps"
	"strings"

	"github.com/Praximations/cloudflare/internal/model"
)

// Caller is the API surface the scenario helpers need; testenv.Env and
// Fleet implement it. Call must fail the test unless the answer is 2xx,
// decode it into out (unless nil) and return the revision of a write.
type Caller interface {
	Call(method, path string, body, out any) uint64
}

// SiteSettings are the zone settings Site uses: plain HTTP to origins and
// no managed certificate (whose issuance would publish later revisions in
// the background and blur the revision a scenario watches).
func SiteSettings(extra map[string]any) map[string]any {
	s := map[string]any{"ssl_mode": "flexible", "auto_certificates": false}
	maps.Copy(s, extra)
	return s
}

// Site creates zone name with SiteSettings(extra), a proxied record www
// (and an unproxied record mail) and a route for www.<name> to a new pool
// of origin. It returns the zone ID and the revision of the last write.
func Site(c Caller, name string, origin model.Origin, extra map[string]any) (string, uint64) {
	var z model.Zone
	c.Call("POST", "/api/v1/zones", map[string]any{"name": name, "settings": SiteSettings(extra)}, &z)
	c.Call("POST", "/api/v1/zones/"+z.ID+"/dns_records", model.Record{Name: "www", Type: "A", Content: "192.0.2.10", Proxied: true}, nil)
	c.Call("POST", "/api/v1/zones/"+z.ID+"/dns_records", model.Record{Name: "mail", Type: "A", Content: "192.0.2.25"}, nil)
	var p model.Pool
	c.Call("POST", "/api/v1/pools", model.Pool{Name: "web-" + strings.ReplaceAll(name, ".", "-"), Origins: []model.Origin{origin}}, &p)
	rev := c.Call("POST", "/api/v1/zones/"+z.ID+"/routes", model.Route{Host: "www." + name, Pools: []string{p.ID}}, nil)
	return z.ID, rev
}
