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
	"time"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/rollout"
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

// The change budget's history is an optional field of format 1: it round
// trips, and a file written before it existed reads with no budget.
func TestRolloutStateFileBudget(t *testing.T) {
	cfg := edgeconfig.Empty()
	cfg.Epoch, cfg.Rev = "e1", 7
	cfg.Digest = edgeconfig.ComputeDigest(cfg)
	enc, err := encodeStable(cfg)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 2, 20, 17, 56, 0, 0, time.UTC)
	budget := &rollout.BudgetState{Epoch: "e1", Entries: []rollout.BudgetEntry{
		{Rev: 5, Since: at, Items: map[string]int{"zones": 20}},
		{Rev: 7, Since: at.Add(time.Minute), Items: map[string]int{"zones": 17}},
	}}
	dir := t.TempDir()
	path := filepath.Join(dir, "with.json")
	if err := writeRolloutFile(path, &rolloutFile{Format: rolloutFileFormat, Epoch: "e1", Stable: 7, Config: enc, Budget: budget}); err != nil {
		t.Fatal(err)
	}
	f, _, err := readRolloutFile(path)
	if err != nil || f.Budget == nil || len(f.Budget.Entries) != 2 || f.Budget.Entries[1].Items["zones"] != 17 ||
		!f.Budget.Entries[0].Since.Equal(at) {
		t.Fatalf("read back %+v: %v", f, err)
	}
	old := filepath.Join(dir, "old.json")
	raw := `{"format":1,"epoch":"e1","stable":7,"config":` + string(enc) + `}`
	if err := os.WriteFile(old, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	if f, _, err := readRolloutFile(old); err != nil || f.Budget != nil {
		t.Fatalf("file without a budget: %+v, %v", f, err)
	}
}
