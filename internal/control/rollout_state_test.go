package control

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/rollout"
	"github.com/Praximations/cloudflare/internal/store"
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

// addUnknownSetting rewrites the state file at path as a newer build of the
// control plane would have written it: its config holds a setting that this
// build does not know, which the digest covers. It returns that digest.
func addUnknownSetting(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var f rolloutFile
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	cfg, err := edgeconfig.Decode(bytes.NewReader(f.Config))
	if err != nil {
		t.Fatal(err)
	}
	enc := func(c edgeconfig.Config) []byte {
		var b bytes.Buffer
		if err := edgeconfig.Encode(&b, &c); err != nil {
			t.Fatal(err)
		}
		return bytes.Replace(bytes.TrimSuffix(b.Bytes(), []byte("\n")), []byte(`"ssl_mode":`), []byte(`"x_test_setting":true,"ssl_mode":`), 1)
	}
	bare := *cfg
	bare.Rev, bare.Digest, bare.Generated, bare.Signatures = 0, "", time.Time{}, nil
	sum := sha256.Sum256(enc(bare))
	full := *cfg
	full.Digest = hex.EncodeToString(sum[:])
	f.Config = enc(full)
	if raw, err = json.Marshal(f); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return full.Digest
}

// A control plane started on the state file of a newer build (a downgrade)
// does not use a saved config that holds settings it does not know: it edits
// copies of its stable config. It says so, keeps the file aside, and no edge
// gets the revision it compiles itself before somebody approves it.
func TestRestartOnNewerBuildsState(t *testing.T) {
	m := &midRollout{st: store.NewMemory(), file: filepath.Join(t.TempDir(), "rollout.json")}
	t.Cleanup(func() { m.st.Close() })
	a := newRolloutEnv(t, m.st, m.withFile)
	z := a.zone(t, "example.com")
	m.rev = a.publish(t).Rev
	edges := []string{"edge-canary", "edge-1", "edge-2"}
	for _, e := range edges {
		a.report(t, e, cohortOf(e), m.rev)
	}
	a.tick()
	a.wantPhase(t, rollout.PhaseComplete, m.rev)
	digest := addUnknownSetting(t, m.file)

	const reason = "was written by a newer build of the control plane: its config holds settings this build does not know and cannot publish (zones[].settings.x_test_setting)"
	if _, _, err := readRolloutFile(m.file); err == nil || !strings.Contains(err.Error(), reason) {
		t.Fatalf("reading the file: %v, want %q", err, reason)
	}

	var logs hstsLog
	b := m.newProcess(t, func(o *Options) { o.Logger = slog.New(slog.NewTextHandler(&logs, nil)) })
	run := func(id string, rev uint64, digest string) {
		t.Helper()
		if err := b.hub.Report(context.Background(), configsync.Status{EdgeID: id, Cohort: cohortOf(id), MaxSchema: edgeconfig.SchemaVersion,
			Applied: configsync.Version{Epoch: m.st.Epoch(), Rev: rev}, AppliedDigest: digest}); err != nil {
			t.Fatal(err)
		}
	}
	for _, e := range edges {
		run(e, m.rev, digest)
	}
	b.start(t)
	b.endRound()
	for range 3 {
		b.tick()
	}
	if l := logs.String(); !strings.Contains(l, "level=ERROR") || !strings.Contains(l, reason) {
		t.Fatalf("logged:\n%s\nwant an error with %q", l, reason)
	}
	if _, err := os.Stat(m.file + ".unusable"); err != nil {
		t.Fatalf("the file is not kept aside: %v", err)
	}
	cur := b.hub.Current()
	if cur.Rev != m.rev+1 || cur.NewerContent() {
		t.Fatalf("published rev %d (settings of a newer build: %t), want rev %d compiled here", cur.Rev, cur.NewerContent(), m.rev+1)
	}
	b.wantPhase(t, rollout.PhaseHeld, cur.Rev)
	for _, e := range edges {
		if tg, ok := b.svc.RolloutTarget(e, cohortOf(e)); ok && tg == cur.Rev {
			t.Fatalf("%s is served rev %d without an approval", e, tg)
		}
	}

	// Approved, it rolls out in stages, and further changes work.
	if _, err := b.svc.ApproveRollout(context.Background(), cur.Rev); err != nil {
		t.Fatal(err)
	}
	b.tick()
	if tg := b.targets(); tg[cur.Rev] != 1 {
		t.Fatalf("after the approval: targets %v, want rev %d on the canary alone", tg, cur.Rev)
	}
	walkRollout(t, b, cur.Rev)
	b.record(t, z.ID, "www.example.com", model.TypeA, "192.0.2.80", false)
	next := b.publish(t)
	b.tick()
	b.wantPhase(t, rollout.PhaseRolling, next.Rev)
	walkRollout(t, b, next.Rev)
}
