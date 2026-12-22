package compile

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
)

// hstsInput (golden "hsts"): with Platform.ZoneHSTS, an enabled zone's
// policy is published with its values (include_subdomains and preload
// omitted when false), a disabled zone and the platform zone carry none,
// and an enabled max_age 0 (a withdrawal) is published as such.
func hstsInput(t testing.TB) *Input {
	sub := newZone("zn_sub", "sub.test", 3)
	sub.Settings.AlwaysUseHTTPS = true
	sub.Settings.HSTS = model.HSTSSettings{Enabled: true, MaxAge: 31536000, IncludeSubdomains: true}
	pre := newZone("zn_pre", "preload.test", 4)
	pre.Settings.SSLMode = model.SSLStrict
	pre.Settings.HSTS = model.HSTSSettings{Enabled: true, MaxAge: 63072000, IncludeSubdomains: true, Preload: true}
	plain := newZone("zn_plain", "plain.test", 5)
	plain.Settings.HSTS = model.HSTSSettings{Enabled: true, MaxAge: 300}
	off := newZone("zn_off", "off.test", 6)
	off.Settings.HSTS = model.HSTSSettings{Enabled: false, MaxAge: 300, IncludeSubdomains: true}
	gone := newZone("zn_gone", "withdrawn.test", 7)
	gone.Settings.HSTS = model.HSTSSettings{Enabled: true, MaxAge: 0}
	in := newInput(sub, pre, plain, off, gone)
	in.Platform.Zone = "platform.test"
	in.Platform.ZoneHSTS = true
	in.Records = []*model.Record{
		proxied(rec(t, "rr_1", "zn_sub", "www.sub.test", model.TypeA, "192.0.2.1")),
		proxied(rec(t, "rr_2", "zn_off", "www.off.test", model.TypeA, "192.0.2.2")),
	}
	return in
}

// compileHSTSZone compiles one zone named example.com with settings hsts
// and the given ZoneHSTS.
func compileHSTSZone(t *testing.T, hsts model.HSTSSettings, publish bool) *edgeconfig.Config {
	t.Helper()
	z := newZone("zn_com", "example.com", 3)
	z.Settings.HSTS = hsts
	in := newInput(z)
	in.Platform.ZoneHSTS = publish
	in.Records = []*model.Record{proxied(rec(t, "rr_1", "zn_com", "www.example.com", model.TypeA, "192.0.2.1"))}
	cfg, err := Compile(in)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestHSTSCompile(t *testing.T) {
	cfg, err := Compile(hstsInput(t))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]*edgeconfig.HSTS{
		"sub.test":       {MaxAge: 31536000, IncludeSubdomains: true},
		"preload.test":   {MaxAge: 63072000, IncludeSubdomains: true, Preload: true},
		"plain.test":     {MaxAge: 300},
		"off.test":       nil,
		"withdrawn.test": {MaxAge: 0},
		"platform.test":  nil,
	}
	if len(cfg.Zones) != len(want) {
		t.Fatalf("%d zones", len(cfg.Zones))
	}
	for _, z := range cfg.Zones {
		w, ok := want[z.Name]
		if !ok {
			t.Fatalf("unexpected zone %s", z.Name)
		}
		got := z.Settings.HSTS
		if (got == nil) != (w == nil) || (got != nil && *got != *w) {
			t.Errorf("zone %s: hsts %+v, want %+v", z.Name, got, w)
		}
	}

	// The per-zone dry run the control plane runs in write transactions
	// gives the same settings.
	in := hstsInput(t)
	for _, z := range in.Zones {
		cz, _, err := CompileZone(in.Platform, z, in.Records, nil, nil, nil, now)
		if err != nil {
			t.Fatal(err)
		}
		w := want[z.Name]
		if got := cz.Settings.HSTS; (got == nil) != (w == nil) || (got != nil && *got != *w) {
			t.Errorf("CompileZone %s: hsts %+v, want %+v", z.Name, got, w)
		}
	}

	// A stored policy that is invalid fails the compile like any invalid
	// setting (the control plane never commits one).
	bad := newZone("zn_bad", "bad.test", 1)
	bad.Settings.HSTS = model.HSTSSettings{Enabled: true, MaxAge: model.MaxHSTSMaxAge + 1}
	in = newInput(bad)
	in.Platform.ZoneHSTS = true
	if _, err := Compile(in); err == nil || !strings.Contains(err.Error(), "hsts.max_age") {
		t.Fatalf("invalid policy: %v", err)
	}
}

// Without -zone-hsts the snapshot never carries the field: a zone with the
// most far-reaching policy compiles to the same bytes, digest included, as
// the same zone without one, and no "hsts" key appears.
func TestHSTSNotPublishedIsByteIdentical(t *testing.T) {
	policy := model.HSTSSettings{Enabled: true, MaxAge: model.MaxHSTSMaxAge, IncludeSubdomains: true, Preload: true}
	on := compileHSTSZone(t, policy, false)
	off := compileHSTSZone(t, model.HSTSSettings{MaxAge: model.DefaultHSTSMaxAge}, false)
	var a, b bytes.Buffer
	if err := edgeconfig.Encode(&a, on); err != nil {
		t.Fatal(err)
	}
	if err := edgeconfig.Encode(&b, off); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a.Bytes(), b.Bytes()) || on.Digest != off.Digest {
		t.Fatalf("flag off: an enabled zone changes the config:\n%s\n%s", a.Bytes(), b.Bytes())
	}
	if bytes.Contains(a.Bytes(), []byte(`"hsts"`)) {
		t.Fatalf("flag off: the config carries hsts: %s", a.Bytes())
	}
	// The flag alone (no zone enabled) changes nothing either.
	none := compileHSTSZone(t, model.HSTSSettings{MaxAge: 300, IncludeSubdomains: true}, true)
	if none.Digest != off.Digest {
		t.Fatal("flag on without an enabled zone changed the digest")
	}
	// The existing goldens were produced before the field existed (80e418e);
	// TestGolden keeps them byte-identical. Check one directly as well.
	want, err := os.ReadFile(filepath.Join("testdata", "basic.golden"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(want, []byte(`"hsts"`)) {
		t.Fatal("basic.golden carries hsts")
	}
}

// olderEdgeDecode re-encodes cfg as an edge built before the field reads
// it: the same struct without ZoneSettings.HSTS (drop the key, which is the
// last of settings, then Decode, which recomputes the digest).
func olderEdgeDecode(t *testing.T, cfg *edgeconfig.Config) error {
	t.Helper()
	var b bytes.Buffer
	if err := edgeconfig.Encode(&b, cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := edgeconfig.Decode(bytes.NewReader(b.Bytes())); err != nil {
		t.Fatalf("a current edge refused the config: %v", err)
	}
	dec := json.NewDecoder(&b)
	dec.UseNumber()
	var raw map[string]any
	if err := dec.Decode(&raw); err != nil {
		t.Fatal(err)
	}
	for _, rz := range raw["zones"].([]any) {
		delete(rz.(map[string]any)["settings"].(map[string]any), "hsts")
	}
	old, err := json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	_, err = edgeconfig.Decode(bytes.NewReader(old))
	return err
}

// What an edge built before the field does with each kind of config: it
// accepts every config of a control plane without -zone-hsts, or with it
// while no zone enables HSTS; it rejects a config that carries a policy
// (digest mismatch) and keeps its last good config. (The real 80e418e
// decoder gives the same results: see the wiring notes.)
func TestHSTSOlderEdges(t *testing.T) {
	policy := model.HSTSSettings{Enabled: true, MaxAge: 31536000, IncludeSubdomains: true}
	if err := olderEdgeDecode(t, compileHSTSZone(t, policy, false)); err != nil {
		t.Fatalf("flag off: an older edge refused the config: %v", err)
	}
	if err := olderEdgeDecode(t, compileHSTSZone(t, model.HSTSSettings{MaxAge: 300}, true)); err != nil {
		t.Fatalf("flag on, no zone enabled: an older edge refused the config: %v", err)
	}
	err := olderEdgeDecode(t, compileHSTSZone(t, policy, true))
	if !errors.Is(err, edgeconfig.ErrDigestMismatch) {
		t.Fatalf("flag on, zone enabled: an older edge got %v, want a digest mismatch", err)
	}
}

func TestHSTSMaxAgeBoundsAgree(t *testing.T) {
	if model.MaxHSTSMaxAge != edgeconfig.MaxHSTSMaxAge {
		t.Fatalf("model.MaxHSTSMaxAge %d != edgeconfig.MaxHSTSMaxAge %d", model.MaxHSTSMaxAge, edgeconfig.MaxHSTSMaxAge)
	}
}
