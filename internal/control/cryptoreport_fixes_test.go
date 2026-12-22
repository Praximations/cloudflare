package control

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Praximations/cloudflare/internal/configsync"
	edgepkg "github.com/Praximations/cloudflare/internal/edge"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/store"
)

// Offline, -kex prefer follows the TLS defaults of the service's process
// (its GODEBUG), which the report process does not see: kex_listener does
// not take the report process's own self-test (section report_process)
// for the service's. -kex require is hybrid whatever the defaults.
func TestOfflineCryptoReportKexListener(t *testing.T) {
	ca := newCrCA(t, "Listener CA")
	k := crKey(t, elliptic.P256())
	leaf, _ := crIssue(t, "api.example", []string{"api.example"}, &k.PublicKey, ca.cert, ca.key, time.Now().Add(-day), time.Now().Add(200*day), false)
	for _, c := range []struct {
		name, mode string
		self       CryptoSelfTest
		quantum    string
	}{
		{"prefer, self-test ok", "prefer", CryptoSelfTest{Ran: true, OK: true}, ""},
		{"default mode, self-test ok", "", CryptoSelfTest{Ran: true, OK: true}, ""},
		{"prefer, defaults classical", "prefer", CryptoSelfTest{Ran: true, DefaultsClassical: true, Error: "tlskex: the default key exchange is classical"}, ""},
		{"prefer, self-test failed", "prefer", CryptoSelfTest{Ran: true, Error: "handshake: boom"}, ""},
		{"require", "require", CryptoSelfTest{Ran: true, OK: true}, QuantumHybrid},
	} {
		t.Run(c.name, func(t *testing.T) {
			st := store.NewMemory()
			defer st.Close()
			o := Options{Platform: testPlatform(), Crypto: CryptoFacts{Known: true,
				Listener: &CryptoListener{Addr: "0.0.0.0:8443", Chain: []*x509.Certificate{leaf, ca.cert}, Kex: c.mode}}}
			rep, err := OfflineCryptoReport(context.Background(), st, o, CryptoLive{Kex: &CryptoKex{SelfTest: c.self}, Fleet: true})
			if err != nil {
				t.Fatal(err)
			}
			crCheckShape(t, rep)
			it := crItem(t, rep, "kex_listener")
			if it.Section != "key_exchange" || it.Quantum != c.quantum || it.Status != CryptoOK {
				t.Errorf("kex_listener = %+v, want quantum %q, ok", it, c.quantum)
			}
			if c.mode != "require" && (!strings.Contains(it.Reason, "GET /api/v1/crypto") || !strings.Contains(it.Reason, "service's")) {
				t.Errorf("kex_listener reason %q does not point at the service's report", it.Reason)
			}
			if st := crItem(t, rep, "kex_self_test"); st.Section != "report_process" {
				t.Errorf("kex_self_test = %+v", st)
			}
		})
	}
}

// An edge whose admin listener serves plain HTTP on a non-loopback address
// (admin_plaintext) sends its admin token in clear text: bad, like the
// control plane's own plain HTTP listener.
func TestCryptoReportEdgeAdminPlaintext(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock()
	hub := configsync.NewHub(configsync.HubOptions{Now: clk.Now, Logger: quietLogger(), LiveWindow: time.Minute})
	ed := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{6}, 32))
	e := newEnv(t, func(o *Options) { o.Hub = hub; o.Now = clk.Now; o.SigningKeys = []ed25519.PrivateKey{ed} })
	e.zone(t, "example.com")
	e.svc.publish(ctx)
	cur := hub.Current()
	if cur == nil {
		t.Fatal("nothing published")
	}
	for _, id := range []string{"edge-1", "edge-2"} {
		var alarms []string
		if id == "edge-1" {
			alarms = []string{edgepkg.AlarmAdminPlaintext}
		}
		err := hub.Report(ctx, configsync.Status{EdgeID: id, Applied: configsync.Version{Epoch: cur.Epoch, Rev: cur.Rev}, Alarms: alarms, Reported: clk.Now()})
		if err != nil {
			t.Fatal(err)
		}
	}
	rep := crReport(t, e.svc, CryptoLive{})
	crCheckShape(t, rep)
	it := crItem(t, rep, "edge_alarm:"+edgepkg.AlarmAdminPlaintext)
	if it.Status != CryptoBad || it.Group != "edges" || it.Count != 1 || !strings.Contains(it.Reason, "1 of 2 live edges: edge-1") ||
		!strings.Contains(it.UsedFor, "clear text") {
		t.Errorf("admin_plaintext = %+v", it)
	}
	if edges := crItem(t, rep, "edges"); edges.Status != CryptoBad {
		t.Errorf("edges = %+v", edges)
	}
	if rep.Summary.Status != CryptoBad || rep.Summary.Bad != 1 {
		t.Errorf("summary = %+v", rep.Summary)
	}
}

// Every not_post_quantum item's reason keeps the marker when the reason is
// clipped to maxCryptoReason, and stays valid UTF-8.
func TestCryptoReportLongReasonKeepsMarker(t *testing.T) {
	b := &cryptoBuilder{src: cryptoSources{source: CryptoSourceLive, now: time.Now(), live: CryptoLive{Fleet: true}}}
	for _, it := range []CryptoItem{
		{Name: "multibyte", Reason: strings.Repeat("é", 400)},
		{Name: "marker past the clip", Reason: strings.Repeat("x", 600) + notPostQuantumSuffix},
		{Name: "control characters", Reason: strings.Repeat("\x01y", 600)},
		{Name: "short", Reason: "short" + notPostQuantumSuffix},
		{Name: "exact", Reason: strings.Repeat("z", maxCryptoReason)},
	} {
		it.Section, it.Quantum, it.Status = "signing", QuantumClassical, CryptoOK
		b.add(it)
	}
	rep := b.finish()
	for _, it := range rep.Items {
		if len(it.Reason) > maxCryptoReason || !utf8.ValidString(it.Reason) || !strings.HasSuffix(it.Reason, notPostQuantum) {
			t.Errorf("%s: %d bytes, valid %v, ends %q", it.Name, len(it.Reason), utf8.ValidString(it.Reason), it.Reason[max(0, len(it.Reason)-24):])
		}
		if n := strings.Count(it.Reason, notPostQuantum); n != 1 {
			t.Errorf("%s: the marker appears %d times", it.Name, n)
		}
	}
	if it := crItem(t, rep, "short"); it.Reason != "short"+notPostQuantumSuffix {
		t.Errorf("short reason changed: %q", it.Reason)
	}
}

// Certificate names of up to 253 bytes are clipped in a soonest row's
// reason and used_for, so the rest of the reason (the action, the marker)
// and the issuer stay.
func TestCryptoReportLongCertificateNames(t *testing.T) {
	e := newEnv(t)
	z := e.zone(t, "example.com")
	ca := newCrCA(t, "CA")
	long := func(c string) []string {
		var out []string
		for i := range 4 {
			l := strings.Repeat(c, 63)
			out = append(out, l+"."+l+"."+l+"."+strings.Repeat(c, 48)+string(rune('0'+i))+".example.com")
		}
		return out
	}
	now := time.Now()
	putDocs(t, e.store, model.KindCertificate,
		ca.issue(t, "ct_ok", z.ID, long("a"), now.Add(-day), now.Add(200*day), nil),
		ca.issue(t, "ct_warn", z.ID, long("b"), now.Add(-70*day), now.Add(20*day), nil))
	if n := len(long("a")[0]); n != 253 {
		t.Fatalf("name of %d bytes", n)
	}
	rep := crReport(t, e.svc, CryptoLive{Fleet: true})
	crCheckShape(t, rep)
	for _, c := range []struct{ id, status, want string }{
		{"ct_ok", CryptoOK, "and 1 more in "},
		{"ct_warn", CryptoWarn, "(cert_expiring): renew or replace it"},
	} {
		it := crItem(t, rep, "zone_certificate:"+c.id)
		if it.Status != c.status || it.Quantum != QuantumClassical {
			t.Errorf("%s = %+v", c.id, it)
		}
		if len(it.Reason) > maxCryptoReason || !strings.Contains(it.Reason, c.want) || !strings.HasSuffix(it.Reason, notPostQuantum) ||
			!strings.Contains(it.Reason, "...") {
			t.Errorf("%s: reason (%d bytes) %q", c.id, len(it.Reason), it.Reason)
		}
		if !strings.HasSuffix(it.UsedFor, "(+3 more), managed/devca") {
			t.Errorf("%s: used_for %q", c.id, it.UsedFor)
		}
	}
}

// The platform secret's age is the current secret's: data.secret_since,
// which a rotation sets when it makes a new secret current, not the item's
// created_at, which store.Update keeps. A document without it (written
// before rotation support) or with an unreadable one falls back to
// created_at.
func TestCryptoReportPlatformSecretSince(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock()
	e := newEnv(t, func(o *Options) { o.Now = clk.Now })
	secret := func(b byte) string {
		return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, platformSecretLen))
	}
	putDocs(t, e.store, model.KindSystem, &model.SystemItem{Meta: model.Meta{ID: platformSecretItemID},
		Data: json.RawMessage(`{"secret":"` + secret(1) + `"}`)})
	var created time.Time
	err := e.store.View(ctx, func(tx store.Tx) error {
		item, err := store.Get[*model.SystemItem](tx, model.KindSystem, platformSecretItemID)
		if err == nil {
			created = item.CreatedAt
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	setData := func(data string) {
		t.Helper()
		_, err := e.store.Update(ctx, func(tx store.Tx) error {
			item, err := store.Get[*model.SystemItem](tx, model.KindSystem, platformSecretItemID)
			if err != nil {
				return err
			}
			item.Data = json.RawMessage(data)
			return store.Update(tx, model.KindSystem, item)
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	// alarm: the document's rotation members are unusable
	// (platform_secret_rotation_unreadable), so platform_secret_rotation is
	// warn, and with it the row.
	check := func(step string, since time.Time, days int, alarm bool) {
		t.Helper()
		it := crItem(t, crReport(t, e.svc, CryptoLive{}), "platform_secret")
		want := "current secret since " + since.UTC().Format(time.DateOnly) + " (" + strconv.Itoa(days) + " days)"
		status := CryptoOK
		if alarm {
			want, status = want+"; rows of this group: 1 warn", CryptoWarn
		}
		if it.Reason != want || !it.CreatedAt.Equal(since) || it.Status != status {
			t.Errorf("%s: reason %q created_at %v, want %q and %v", step, it.Reason, it.CreatedAt, want, since)
		}
	}
	clk.mu.Lock()
	clk.t = created.Add(400*day + time.Hour)
	clk.mu.Unlock()
	check("no secret_since", created, 400, false)

	rotated := clk.Now()
	setData(`{"secret":"` + secret(2) + `","secret_since":"` + rotated.Format(time.RFC3339Nano) + `","previous_secret":"` + secret(1) + `"}`)
	check("rotated", rotated, 0, true)
	// The rotation members are secrets (cryptoFieldClasses): never shown.
	secrets := storedSecrets(t, e.store)
	if _, ok := secrets["system/"+platformSecretItemID+".previous_secret"]; !ok {
		t.Fatalf("previous_secret is not scanned for: %v", slices.Collect(maps.Keys(secrets)))
	}
	out, err := json.Marshal(crReport(t, e.svc, CryptoLive{Fleet: true}))
	if err != nil {
		t.Fatal(err)
	}
	assertNoSecrets(t, "the report after a rotation", out, secrets)
	clk.Advance(3*day + time.Hour)
	check("3 days after the rotation", rotated, 3, true)
	setData(`{"secret":"` + secret(2) + `","secret_since":"` + rotated.Format(time.RFC3339Nano) + `"}`)
	check("3 days after the rotation, without its members", rotated, 3, false)

	setData(`{"secret":"` + secret(2) + `","secret_since":"yesterday"}`)
	check("unreadable secret_since", created, 403, true)
}
