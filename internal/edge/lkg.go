package edge

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"

	"github.com/Praximations/cloudflare/internal/configsync"
)

// lkgPath is the last-known-good file, or "" without a state directory.
func (e *Edge) lkgPath() string {
	if e.o.StateDir == "" {
		return ""
	}
	return filepath.Join(e.o.StateDir, lkgFile)
}

// loadLKG loads the last-known-good config from StateDir, if any, before
// the first poll, so the edge serves at once even when the control plane is
// unreachable (fail static). A missing, corrupt, unverifiable or unloadable
// file is logged and ignored; a corrupt one (it exists but cannot be read
// back intact) raises lkg_corrupt, an unverifiable one lkg_untrusted. It
// returns the version loaded.
func (e *Edge) loadLKG() (configsync.Version, bool) {
	path := e.lkgPath()
	if path == "" {
		return configsync.Version{}, false
	}
	cfg, err := configsync.ReadFile(path) // decodes and checks schema and digest
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			e.log.Info("no last-known-good config yet", "path", path)
		} else {
			e.noteLKGCorrupt(path, err) // trust_alarms.go: alarm lkg_corrupt, logged at error
		}
		return configsync.Version{}, false
	}
	if err := e.load(cfg, true); err != nil {
		e.log.Error("ignoring a last-known-good config that does not load", "path", path, "epoch", cfg.Epoch, "rev", cfg.Rev, "err", err)
		return configsync.Version{}, false
	}
	e.noteLKGLoaded(cfg) // trust_alarms.go: what the file holds, for sig_alg_requirable
	return configsync.Of(cfg), true
}

// writeLKG persists cfg (atomically, mode 0600) after it passed a clean
// watchdog window. A failure raises the "lkg_write_failed" alarm until a
// later write succeeds; serving is unaffected. e.loadMu is held.
func (e *Edge) writeLKG(gen *generation) {
	path := e.lkgPath()
	if path == "" {
		return
	}
	err := configsync.WriteFile(path, gen.cfg)
	e.mu.Lock()
	e.lkgFailed = err != nil
	e.mu.Unlock()
	if err != nil {
		e.log.Error("writing the last-known-good config failed", "path", path, "rev", gen.ver.Rev, "err", err)
		return
	}
	e.noteLKGWritten(gen) // trust_alarms.go: clears lkg_corrupt; what the file holds, for sig_alg_requirable
	e.log.Info("last-known-good config written", "path", path, "epoch", gen.ver.Epoch, "rev", gen.ver.Rev)
}

// ---- reverted revisions -------------------------------------------------------------

const (
	// revertedFile, inside StateDir, holds the revisions the watchdog
	// reverted, so a restart does not re-apply one the source still
	// targets (unless the edge has nothing else to run, see Edge.Load), and
	// the last revert for Status.Reverted.
	revertedFile = "reverted.json"
	// maxRevertedFileBytes bounds what is read of revertedFile.
	maxRevertedFileBytes = 64 << 10
)

// revertedState is the content of revertedFile.
type revertedState struct {
	Versions []configsync.Version `json:"versions"`       // oldest first
	Last     *configsync.Revert   `json:"last,omitempty"` // the last revert
}

func (e *Edge) revertedPath() string {
	if e.o.StateDir == "" {
		return ""
	}
	return filepath.Join(e.o.StateDir, revertedFile)
}

// loadRevertedState restores the reverted revisions (and the last revert)
// persisted by an earlier run. A missing file is normal; an unreadable or
// malformed one is logged and ignored. Entries with an over-long epoch are
// dropped; at most the last maxRevertedVersions are kept.
func (e *Edge) loadRevertedState() {
	path := e.revertedPath()
	if path == "" {
		return
	}
	data, err := readBounded(path, maxRevertedFileBytes)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			e.log.Error("ignoring an unreadable reverted-revisions file", "path", path, "err", err)
		}
		return
	}
	var st revertedState
	if err := json.Unmarshal(data, &st); err != nil {
		e.log.Error("ignoring a malformed reverted-revisions file", "path", path, "err", err)
		return
	}
	vs := slices.DeleteFunc(st.Versions, func(v configsync.Version) bool { return len(v.Epoch) > maxEpochLen })
	vs = vs[max(len(vs)-maxRevertedVersions, 0):]
	e.loadMu.Lock()
	defer e.loadMu.Unlock()
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, v := range vs {
		e.wd.MarkReverted(v)
	}
	if r := st.Last; r != nil && len(r.From.Epoch) <= maxEpochLen && len(r.To.Epoch) <= maxEpochLen {
		last := *r
		last.Reason = clip(last.Reason, maxStatusError)
		e.reverted = &last
	}
	if len(vs) > 0 {
		e.log.Info("restored the revisions the watchdog reverted; the edge applies one again only when it has no other config", "path", path, "count", len(vs))
	}
}

// writeRevertedState persists the reverted revisions and the last revert
// (atomically, mode 0600). A failure raises "reverted_write_failed" until a
// later write succeeds. e.loadMu is held.
func (e *Edge) writeRevertedState() {
	path := e.revertedPath()
	if path == "" {
		return
	}
	e.mu.Lock()
	st := revertedState{Versions: e.wd.RevertedVersions(), Last: e.reverted}
	data, err := json.Marshal(st)
	e.mu.Unlock()
	if err == nil {
		err = writeFileAtomic(path, data)
	}
	e.mu.Lock()
	e.revertFailed = err != nil
	e.mu.Unlock()
	if err != nil {
		e.log.Error("persisting the reverted revisions failed; a restart could re-apply one", "path", path, "err", err)
	}
}

// readBounded reads path, failing if it holds more than limit bytes.
func readBounded(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("larger than %d bytes", limit)
	}
	return data, nil
}

// writeFileAtomic writes data to path with mode 0600 through a synced
// temporary file renamed over path, so a crash leaves the old content or
// the new, never a torn file.
func writeFileAtomic(path string, data []byte) (err error) {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			_ = f.Close()
			_ = os.Remove(tmp)
		}
	}()
	if err = f.Chmod(0o600); err != nil {
		return err
	}
	if _, err = f.Write(data); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmp, path); err != nil {
		return err
	}
	if d, derr := os.Open(dir); derr == nil { // make the rename durable (best effort)
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}
