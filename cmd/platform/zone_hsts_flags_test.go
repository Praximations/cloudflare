package main

import (
	"flag"
	"io"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/Praximations/cloudflare/internal/control"
)

// TestControlZoneHSTSFlag: -zone-hsts (the name the control package's
// warnings use) reaches the compiler's platform parameters; it is on by
// default and =false turns it off. `platform dev` always publishes.
func TestControlZoneHSTSFlag(t *testing.T) {
	newFS := func() (*flag.FlagSet, *controlFlags) {
		fs := flag.NewFlagSet("control", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		f := &controlFlags{}
		f.define(fs)
		return fs, f
	}
	fs, f := newFS()
	fl := fs.Lookup(strings.TrimPrefix(control.ControlOptionZoneHSTS, "-"))
	if fl == nil {
		t.Fatalf("%s is not a flag of platform control", control.ControlOptionZoneHSTS)
	}
	if fl.DefValue != "true" {
		t.Fatalf("%s defaults to %s, want true", control.ControlOptionZoneHSTS, fl.DefValue)
	}
	if err := fs.Parse(nil); err != nil {
		t.Fatal(err)
	}
	if o, err := f.build(); err != nil || !o.Platform.ZoneHSTS {
		t.Fatalf("default: Platform.ZoneHSTS %v (err %v), want true", o.Platform.ZoneHSTS, err)
	}

	for arg, want := range map[string]bool{control.ControlOptionZoneHSTS: true, control.ControlOptionZoneHSTS + "=false": false} {
		fs, f = newFS()
		if err := fs.Parse([]string{arg}); err != nil {
			t.Fatal(err)
		}
		if o, err := f.build(); err != nil || o.Platform.ZoneHSTS != want {
			t.Fatalf("with %s: Platform.ZoneHSTS %v (err %v), want %v", arg, o.Platform.ZoneHSTS, err, want)
		}
	}

	if !devPlatform().ZoneHSTS {
		t.Fatal("platform dev does not publish zone hsts settings")
	}
}

// A control plane started on a store whose zones enable HSTS that the edges
// may not have yet warns of it once, with the counts, whether -zone-hsts is
// given or not.
func TestControlZoneHSTSStartLog(t *testing.T) {
	dir := t.TempDir()
	const token = "admin-secret-token"
	base := []string{"control", "-listen", "127.0.0.1:0", "-store-file", filepath.Join(dir, "store.json"),
		"-admin-token-file", writeFile(t, filepath.Join(dir, "admin-token"), token+"\n", 0o600)}
	serving := regexp.MustCompile(`msg="control plane serving" url=(\S+)`)
	const pending = "zone hsts: 1 zones enable HSTS"

	cp := start(t, append(base, control.ControlOptionZoneHSTS+"=false")...)
	c := apiClient{t: t, base: cp.waitFor(cp.err, serving)[1], token: token}
	c.do("POST", "/api/v1/zones", map[string]any{"name": "example.com",
		"settings": map[string]any{"always_use_https": true, "hsts": map[string]any{"enabled": true, "max_age": 300, "include_subdomains": true}}}, nil)
	if code := cp.stop(); code != exitOK {
		t.Fatalf("control exited %d", code)
	}
	if l := cp.err.String(); strings.Contains(l, "zone hsts") {
		t.Fatalf("with =false logged:\n%s", l)
	}

	warning := regexp.MustCompile(`level=WARN msg="` + pending + `[^\n]*restart the control plane with -zone-hsts=false now"[^\n]* zones_enabled=1 include_subdomains=1 preload=0 zones_with_names_not_https=0`)
	for _, args := range [][]string{base, append(base, control.ControlOptionZoneHSTS)} {
		cp = start(t, args...)
		cp.waitFor(cp.err, warning)
		cp.stop()
		if l := cp.err.String(); strings.Count(l, "zone hsts") != 1 {
			t.Errorf("logged:\n%s\nwant one line about HSTS", l)
		}
	}
}
