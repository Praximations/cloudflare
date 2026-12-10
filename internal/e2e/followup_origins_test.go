package e2e

import (
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/Praximations/cloudflare/internal/assemble"
	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/edge/egress"
	"github.com/Praximations/cloudflare/internal/edge/reqctx"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/testenv"
)

// TestFollowupOriginChecksAtSave: with edges on the production origin dial
// policy, and the control plane mirroring it (no edge option), a pool on a
// loopback origin is saved with a warning naming the edge option, and the
// edges then refuse that origin exactly as warned (502 origin_forbidden);
// a pool on a cloud metadata address is refused at save time (422) instead
// of failing at request time.
func TestFollowupOriginChecksAtSave(t *testing.T) {
	env := testenv.Start(t, testenv.Options{
		Edge:    func(_ int, c *assemble.EdgeConfig) { c.Origins = egress.Policy{} },
		Control: func(o *control.Options) { o.EdgeOrigins = control.EdgeOriginPolicy{} },
	})
	var hits atomic.Int64
	origin := env.Origin(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("loopback origin"))
	}))

	var pool struct {
		model.Pool
		Warnings []control.OriginWarning `json:"warnings"`
	}
	env.Call("POST", "/api/v1/pools", model.Pool{Name: "lo", Origins: []model.Origin{origin.PoolOrigin("o1")}}, &pool)
	if len(pool.Warnings) != 1 || pool.Warnings[0].Kind != control.WarnOriginLoopback || pool.Warnings[0].EdgeOption != "-origin-allow-loopback" {
		t.Fatalf("loopback pool saved with warnings %+v, want one naming -origin-allow-loopback", pool.Warnings)
	}
	zone, _ := env.CreateZone("warned.test", map[string]any{"ssl_mode": "flexible"})
	env.CreateRecord(zone.ID, model.Record{Name: "www", Type: "A", Content: "192.0.2.10", Proxied: true})
	_, rev := env.CreateRoute(zone.ID, model.Route{Host: "www.warned.test", Pools: []string{pool.ID}})
	env.WaitApplied(rev)
	r := send(t, env.HTTPClient(0), visit{url: "http://www.warned.test/"})
	if r.status != http.StatusBadGateway || r.header.Get(hdrEdgeError) != reqctx.ErrOriginForbidden || hits.Load() != 0 {
		t.Fatalf("request to the warned origin: %s (origin hits %d), want 502 %s", r.describe(), hits.Load(), reqctx.ErrOriginForbidden)
	}

	for _, addr := range []string{"169.254.169.254", "fd00:ec2::254"} {
		resp := env.Do("POST", "/api/v1/pools", model.Pool{Name: "meta", Origins: []model.Origin{{Name: "m", Address: addr, Port: 80}}})
		var body struct {
			Error struct {
				Code    string             `json:"code"`
				Details []model.FieldError `json:"details"`
			} `json:"error"`
		}
		resp.Decode(t, &body)
		if resp.Status != http.StatusUnprocessableEntity || len(body.Error.Details) != 1 || body.Error.Details[0].Field != "origins[0].address" {
			t.Fatalf("pool on %s: %d %s, want 422 naming origins[0].address", addr, resp.Status, resp.Body)
		}
	}
}
