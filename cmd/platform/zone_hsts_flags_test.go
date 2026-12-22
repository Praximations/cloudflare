package main

import (
	"flag"
	"io"
	"strings"
	"testing"

	"github.com/Praximations/cloudflare/internal/control"
)

// TestControlZoneHSTSFlag: -zone-hsts (the name the control package's
// warnings use) reaches the compiler's platform parameters; it is off by
// default, so configs stay readable by edges built before HSTS support.
// `platform dev` runs one build for both sides and always publishes.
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
	if fl.DefValue != "false" {
		t.Fatalf("%s defaults to %s, want false", control.ControlOptionZoneHSTS, fl.DefValue)
	}
	if err := fs.Parse(nil); err != nil {
		t.Fatal(err)
	}
	if o, err := f.build(); err != nil || o.Platform.ZoneHSTS {
		t.Fatalf("default: Platform.ZoneHSTS %v (err %v), want false", o.Platform.ZoneHSTS, err)
	}

	fs, f = newFS()
	if err := fs.Parse([]string{control.ControlOptionZoneHSTS}); err != nil {
		t.Fatal(err)
	}
	if o, err := f.build(); err != nil || !o.Platform.ZoneHSTS {
		t.Fatalf("with %s: Platform.ZoneHSTS %v (err %v), want true", control.ControlOptionZoneHSTS, o.Platform.ZoneHSTS, err)
	}

	if !devPlatform().ZoneHSTS {
		t.Fatal("platform dev does not publish zone hsts settings")
	}
}
