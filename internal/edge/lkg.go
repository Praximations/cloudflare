package edge

import (
	"errors"
	"io/fs"
	"path/filepath"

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
// file is logged and ignored. It returns the version loaded.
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
			e.log.Error("ignoring an unreadable last-known-good config", "path", path, "err", err)
		}
		return configsync.Version{}, false
	}
	if err := e.load(cfg, true); err != nil {
		e.log.Error("ignoring a last-known-good config that does not load", "path", path, "epoch", cfg.Epoch, "rev", cfg.Rev, "err", err)
		return configsync.Version{}, false
	}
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
	e.log.Info("last-known-good config written", "path", path, "epoch", gen.ver.Epoch, "rev", gen.ver.Rev)
}
