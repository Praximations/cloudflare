package control

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// The state file is read back only if it is exactly what was written for
// the stable revision; anything else is refused (and the control plane
// falls back to learning the stable revision from the edges).
func TestRolloutStateFileChecks(t *testing.T) {
	cfg := edgeconfig.Empty()
	cfg.Epoch, cfg.Rev = "e1", 7
	cfg.Platform.CDNLoopToken = "example.com"
	cfg.Digest = edgeconfig.ComputeDigest(cfg)
	enc, err := encodeStable(cfg)
	if err != nil {
		t.Fatal(err)
	}
	good := rolloutFile{Format: rolloutFileFormat, Epoch: "e1", Stable: 7, Config: enc}
	dir := t.TempDir()

	path := filepath.Join(dir, "ok.json")
	if err := writeRolloutFile(path, &good); err != nil {
		t.Fatal(err)
	}
	f, got, err := readRolloutFile(path)
	if err != nil || f.Stable != 7 || got.Digest != cfg.Digest {
		t.Fatalf("read back: %+v %+v %v", f, got, err)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
	if _, _, err := readRolloutFile(filepath.Join(dir, "missing.json")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing file: %v", err)
	}

	tampered := bytes.Replace(enc, []byte("example.com"), []byte("example.org"), 1)
	for name, mod := range map[string]func(f *rolloutFile){
		"format":         func(f *rolloutFile) { f.Format = 99 },
		"epoch":          func(f *rolloutFile) { f.Epoch = "e2" },
		"stable rev":     func(f *rolloutFile) { f.Stable = 8 },
		"zero stable":    func(f *rolloutFile) { f.Stable = 0 },
		"digest":         func(f *rolloutFile) { f.Config = tampered },
		"no config":      func(f *rolloutFile) { f.Config = nil },
		"halt not newer": func(f *rolloutFile) { f.Halted = &rolloutHalt{Rev: 7, Digest: "x"} },
	} {
		bad := good
		mod(&bad)
		p := filepath.Join(dir, strings.ReplaceAll(name, " ", "_")+".json")
		raw, err := json.Marshal(bad)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := readRolloutFile(p); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for name, raw := range map[string]string{"garbage": "not json", "empty": "", "trailing": `{"format":1} {}`} {
		p := filepath.Join(dir, name+".json")
		if err := os.WriteFile(p, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := readRolloutFile(p); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
