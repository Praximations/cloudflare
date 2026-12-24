package e2e

import (
	"crypto/ed25519"
	"crypto/sha256"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/Praximations/cloudflare/internal/assemble"
	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/edge"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/testenv"
)

// TestConfigOfLaterBuild: two edges of this build under a control plane of a
// later one (testenv.LaterBuild) that signs its configs. They run a config
// with a setting they do not know, report it, and run it again from their
// state directory while the control plane is away. Of a zone that needs what
// they do not have they refuse the service the requirement concerns, and
// nothing else: requests get 503 edge_too_old, or DNS queries get REFUSED. An
// ordinary config ends all of it.
func TestConfigOfLaterBuild(t *testing.T) {
	seed := sha256.Sum256([]byte("e2e config of a later build"))
	key := ed25519.NewKeyFromSeed(seed[:])
	later := &testenv.LaterBuild{Key: key}
	env := testenv.Start(t, testenv.Options{
		Edges: 2,
		// Only edges that poll over HTTP lose contact with StopControl.
		HTTPSync:    true,
		SigningKeys: []ed25519.PrivateKey{key},
		TrustedKeys: edgeconfig.NewKeys(key.Public().(ed25519.PublicKey)),
		Edge: func(_ int, cfg *assemble.EdgeConfig) {
			tune := cfg.Tune
			cfg.Tune = func(o *edge.Options) {
				tune(o)
				o.Source = later.Wrap(o.Source)
			}
		},
	})
	origin := env.Origin(text("origin"))
	shop, news := webSite(t, env, "shop.test", nil, origin), webSite(t, env, "news.test", nil, origin)
	env.WaitCertificate(shop.ID, "www.shop.test")
	env.WaitCertificate(news.ID, "www.news.test")

	// served checks what visitors of both zones get from every edge.
	served := func(when string, newsTooOld, shopRefused bool) {
		t.Helper()
		for i := range env.Edges() {
			c := env.HTTPClient(i)
			for _, scheme := range []string{"http", "https"} {
				if r := get(t, c, scheme+"://www.shop.test/"); r.status != http.StatusOK || r.body != "origin" {
					t.Fatalf("%s: edge %d, shop.test over %s: %s", when, i, scheme, r.describe())
				}
				r := get(t, c, scheme+"://www.news.test/")
				if newsTooOld {
					if r.status != http.StatusServiceUnavailable || r.header.Get(hdrEdgeError) != "edge_too_old" || r.header.Get("Cache-Control") != "no-store" {
						t.Fatalf("%s: edge %d, news.test over %s: %s; want 503 edge_too_old, not stored", when, i, scheme, r.describe())
					}
				} else if r.status != http.StatusOK || r.body != "origin" {
					t.Fatalf("%s: edge %d, news.test over %s: %s", when, i, scheme, r.describe())
				}
			}
			for _, query := range []func(string, uint16) *dns.Msg{env.DNS(i).Query, env.DNS(i).QueryTCP} {
				for _, name := range []string{"www.shop.test", "www.news.test"} {
					rcode, want := dns.RcodeSuccess, []string{testenv.EdgeIPv4}
					if shopRefused && name == "www.shop.test" {
						rcode, want = dns.RcodeRefused, nil
					}
					if m := query(name, dns.TypeA); m.Rcode != rcode || !slices.Equal(answers(m), want) {
						t.Fatalf("%s: edge %d, DNS answer for %s, want %v:\n%s", when, i, name, want, m)
					}
				}
			}
		}
	}
	// reported checks what every edge says about its config and what the
	// control plane tells the operator.
	reported := func(when string, ignored, unmet []string, lines ...string) {
		t.Helper()
		env.Eventually(when+": the edges' reports", func() error {
			for i := range env.Edges() {
				st, _ := env.HubEdge(i)
				if st.MaxSchema != edgeconfig.SchemaVersion || st.Rejected != nil || !slices.Equal(st.IgnoredSettings, ignored) || !slices.Equal(st.UnmetRequirements, unmet) {
					return fmt.Errorf("edge %d: max schema %d, rejected %v (%s), ignored %q, unmet %q", i, st.MaxSchema, st.Rejected, st.Error, st.IgnoredSettings, st.UnmetRequirements)
				}
			}
			return nil
		})
		var st control.ConfigStatus
		env.Call("GET", "/api/v1/config/status", nil, &st)
		if len(st.Warnings) != len(lines) {
			t.Fatalf("%s: config status warnings %q", when, st.Warnings)
		}
		for i, l := range lines {
			if !strings.HasPrefix(st.Warnings[i], l) {
				t.Fatalf("%s: config status warnings %q", when, st.Warnings)
			}
		}
	}
	const ignoringLine, lackingLine = "ignored_settings: 2 connected edge(s) ", "unmet_requirements: 2 connected edge(s) "
	setting, both := []string{testenv.LaterSetting}, []string{"dns:x-test-need", "x-test-need"}

	served("an ordinary config", false, false)
	reported("an ordinary config", nil, nil)

	settingRec, rev := env.CreateRecord(shop.ID, model.Record{Name: "later", Type: "TXT", Content: "x_test_setting"})
	env.WaitApplied(rev)
	served("a setting this build does not know", false, false)
	reported("a setting this build does not know", setting, nil, ignoringLine)

	needs, rev := env.CreateRecord(news.ID, model.Record{Name: "later", Type: "TXT", Content: "requires=x-test-need"})
	env.WaitApplied(rev)
	served("a requirement this build does not meet", true, false)
	reported("a requirement this build does not meet", setting, []string{"x-test-need"}, ignoringLine, lackingLine)

	dnsNeeds, rev := env.CreateRecord(shop.ID, model.Record{Name: "later", Type: "TXT", Content: "requires=dns:x-test-need"})
	env.WaitApplied(rev)
	served("a requirement for DNS as well", true, true)
	reported("a requirement for DNS as well", setting, both, ignoringLine, lackingLine)

	env.Call("DELETE", "/api/v1/zones/"+shop.ID+"/dns_records/"+settingRec.ID, nil, nil)
	env.Call("DELETE", "/api/v1/zones/"+shop.ID+"/dns_records/"+dnsNeeds.ID, nil, nil)
	rev = env.Call("DELETE", "/api/v1/zones/"+news.ID+"/dns_records/"+needs.ID, nil, nil)
	env.WaitApplied(rev)
	served("ordinary again", false, false)
	reported("ordinary again", nil, nil)

	// The state directory: the config of a later build is what an edge
	// starts from without a control plane.
	env.CreateRecord(shop.ID, model.Record{Name: "later", Type: "TXT", Content: "x_test_setting"})
	env.CreateRecord(shop.ID, model.Record{Name: "later", Type: "TXT", Content: "requires=dns:x-test-need"})
	_, rev = env.CreateRecord(news.ID, model.Record{Name: "later", Type: "TXT", Content: "requires=x-test-need"})
	env.WaitApplied(rev)
	for _, e := range env.Edges() {
		e.WaitLKG(rev)
	}
	env.StopControl()
	for i, e := range env.Edges() {
		env.RestartEdge(i)
		e.WaitApplied(rev)
		if st := e.Status(); st.Applied.Rev != rev || !slices.Equal(st.IgnoredSettings, setting) || !slices.Equal(st.UnmetRequirements, both) {
			t.Fatalf("edge %d restarted from its saved config: revision %d (want %d), ignored %q, unmet %q", i, st.Applied.Rev, rev, st.IgnoredSettings, st.UnmetRequirements)
		}
	}
	served("restarted without a control plane", true, true)
}
