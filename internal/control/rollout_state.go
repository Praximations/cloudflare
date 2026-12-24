package control

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/rollout"
)

// The rollout state file (Options.RolloutStateFile) keeps what a restarted
// control plane needs so that a restart never bypasses staging: the stable
// revision and its config (which can no longer be compiled from the store
// once later revisions are committed), the content digest of a candidate
// halted after it, so that a restart does not roll the same content out
// again, the content digest of the last proposed revision, so that a restart
// does not publish other content under its number (rollout_renumber.go), and
// the change budget's history (budget.go), so that a restart does not reset
// the budget. It is written atomically with mode 0600
// (configs carry private keys) whenever any of them changes. It is not part
// of the store: a store write would itself be a new revision to roll out.
//
// The budget is an optional field of format 1: a file written before it
// existed reads as having no history (the budget then starts from the
// stable revision), and an older control plane ignores it.

// rolloutFileFormat is the version of the file layout.
const rolloutFileFormat = 1

// rolloutFileCompiler numbers what the configs of this build carry that
// those of an earlier one leave out, for rolloutFile.Compiler: 1 is tunnel
// authentication (keys, auth modes, secret graces).
const rolloutFileCompiler = 1

// maxRolloutFile bounds what is read back: one config plus a small header.
const maxRolloutFile = edgeconfig.MaxEncodedSize + 64<<10

// rolloutFile is the stored form.
type rolloutFile struct {
	Format int    `json:"format"`
	Epoch  string `json:"epoch"`
	Stable uint64 `json:"stable"`
	// Halted is set while a candidate newer than Stable is halted.
	Halted *rolloutHalt `json:"halted,omitempty"`
	// Proposed is the last revision proposed after Stable: edges may run it
	// (rollout_renumber.go). A build from before the member ignores it and
	// drops it when it rewrites the file.
	Proposed *rolloutProposed `json:"proposed,omitempty"`
	// Config is the stable revision's config, as edgeconfig.Encode writes it.
	Config json.RawMessage `json:"config"`
	// Budget is the change budget's history and its sticky hold (nil:
	// none saved). It is not covered by the config's signature;
	// RestoreBudget checks its shape.
	Budget *rollout.BudgetState `json:"budget,omitempty"`
	// Compiler is the rolloutFileCompiler of the build that compiled what
	// the edges run. A build from before the member ignores it and drops it
	// when it rewrites the file, which it does before edges get anything it
	// compiled, unless it did not know the stable config either (README,
	// upgrade notes). Below rolloutFileCompiler the edges may run a revision that
	// lacks what this build puts into it (tunnel_restamp.go).
	Compiler int `json:"compiler,omitempty"`
}

// rolloutHalt identifies a halted candidate by revision and content.
type rolloutHalt struct {
	Rev    uint64 `json:"rev"`
	Digest string `json:"digest"`
	Reason string `json:"reason,omitempty"`
}

// encodeStable returns the wire encoding of a stable config for the file.
func encodeStable(c *edgeconfig.Config) ([]byte, error) {
	var buf bytes.Buffer
	if err := edgeconfig.Encode(&buf, c); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// writeRolloutFile atomically replaces path with f: a temporary file in the
// same directory (mode 0600), synced and renamed over path.
func writeRolloutFile(path string, f *rolloutFile) (err error) {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("control: write rollout state: %w", err)
	}
	name := tmp.Name()
	defer func() {
		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(name)
		}
	}()
	if err = tmp.Chmod(0o600); err != nil {
		return fmt.Errorf("control: write rollout state: %w", err)
	}
	w := bufio.NewWriter(tmp)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	if err = enc.Encode(f); err != nil {
		return fmt.Errorf("control: write rollout state: %w", err)
	}
	if err = w.Flush(); err != nil {
		return fmt.Errorf("control: write rollout state: %w", err)
	}
	if err = tmp.Sync(); err != nil {
		return fmt.Errorf("control: write rollout state: %w", err)
	}
	if err = tmp.Close(); err != nil {
		return fmt.Errorf("control: write rollout state: %w", err)
	}
	if err = os.Rename(name, path); err != nil {
		return fmt.Errorf("control: write rollout state: %w", err)
	}
	if d, derr := os.Open(dir); derr == nil { // make the rename durable (best effort)
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// removeRolloutFile removes the file at path.
func removeRolloutFile(path string) error { return os.Remove(path) }

// readRolloutFile reads and checks the file at path: its format, that the
// config decodes (schema and digest), that this build knows all of it and
// that it is the stable revision of the recorded epoch. A missing file yields
// an error matching fs.ErrNotExist.
//
// The guard, the lanes and the change budget work on edited copies of the
// stable config, which a config with settings this build does not know does
// not allow (edgeconfig.ErrEditedConfig). No other config comes from outside
// this process.
func readRolloutFile(path string) (*rolloutFile, *edgeconfig.Config, error) {
	fh, err := os.Open(path)
	if err != nil {
		return nil, nil, fmt.Errorf("control: read rollout state: %w", err)
	}
	defer fh.Close()
	b, err := io.ReadAll(io.LimitReader(fh, maxRolloutFile+1))
	if err != nil {
		return nil, nil, fmt.Errorf("control: read rollout state %s: %w", path, err)
	}
	if len(b) > maxRolloutFile {
		return nil, nil, fmt.Errorf("control: rollout state %s is larger than %d bytes", path, maxRolloutFile)
	}
	var f rolloutFile
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, nil, fmt.Errorf("control: rollout state %s: %w", path, err)
	}
	if f.Format != rolloutFileFormat {
		return nil, nil, fmt.Errorf("control: rollout state %s: unsupported format %d (want %d)", path, f.Format, rolloutFileFormat)
	}
	if len(f.Config) == 0 {
		return nil, nil, fmt.Errorf("control: rollout state %s: no config", path)
	}
	cfg, err := edgeconfig.Decode(bytes.NewReader(f.Config))
	if err != nil {
		return nil, nil, fmt.Errorf("control: rollout state %s: %w", path, err)
	}
	switch {
	case cfg.NewerContent():
		return nil, nil, fmt.Errorf("control: rollout state %s was written by a newer build of the control plane: its config holds settings "+
			"this build does not know and cannot publish (%s)", path, truncate(strings.Join(cfg.IgnoredSettings(), ", "), maxEdgeText))
	case cfg.Digest == "":
		return nil, nil, fmt.Errorf("control: rollout state %s: the config has no digest", path)
	case cfg.Epoch != f.Epoch || cfg.Rev != f.Stable || f.Stable == 0:
		return nil, nil, fmt.Errorf("control: rollout state %s: the config is %s/%d, not the stable revision %s/%d",
			path, cfg.Epoch, cfg.Rev, f.Epoch, f.Stable)
	case f.Halted != nil && f.Halted.Rev <= f.Stable:
		return nil, nil, errors.New("control: rollout state " + path + ": halted revision is not newer than the stable one")
	case f.Proposed != nil && f.Proposed.Rev <= f.Stable:
		return nil, nil, errors.New("control: rollout state " + path + ": proposed revision is not newer than the stable one")
	}
	return &f, cfg, nil
}
