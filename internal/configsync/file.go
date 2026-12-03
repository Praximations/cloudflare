package configsync

import (
	"bufio"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

const defaultFilePoll = time.Second

// WriteFile atomically writes c to path as JSON with mode 0600: it writes a
// temporary file in the same directory, syncs it and renames it over path, so
// a crash leaves either the old file or the new one, never a torn one.
func WriteFile(path string, c *edgeconfig.Config) (err error) {
	if c == nil {
		return errors.New("configsync: write file: nil config")
	}
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("configsync: write file: %w", err)
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			_ = f.Close()
			_ = os.Remove(tmp)
		}
	}()
	if err = f.Chmod(0o600); err != nil {
		return fmt.Errorf("configsync: write file: %w", err)
	}
	w := bufio.NewWriter(f)
	if err = edgeconfig.Encode(w, c); err != nil {
		return fmt.Errorf("configsync: write file: %w", err)
	}
	if err = w.Flush(); err != nil {
		return fmt.Errorf("configsync: write file: %w", err)
	}
	if err = f.Sync(); err != nil {
		return fmt.Errorf("configsync: write file: %w", err)
	}
	if err = f.Close(); err != nil {
		return fmt.Errorf("configsync: write file: %w", err)
	}
	if err = os.Rename(tmp, path); err != nil {
		return fmt.Errorf("configsync: write file: %w", err)
	}
	syncDir(dir)
	return nil
}

// syncDir makes a rename in dir durable. It is best effort: some platforms
// cannot sync directories, and the file itself is already synced.
func syncDir(dir string) {
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	_ = d.Sync()
	_ = d.Close()
}

// ReadFile reads a config written by WriteFile (or a gzip-compressed one, as
// served on the wire) and checks its schema version and digest.
func ReadFile(path string) (*edgeconfig.Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("configsync: read file: %w", err)
	}
	defer f.Close()
	r, err := maybeGunzip(bufio.NewReader(f))
	if err != nil {
		return nil, fmt.Errorf("configsync: read file %s: %w", path, err)
	}
	c, err := edgeconfig.Decode(r)
	if err != nil {
		return nil, fmt.Errorf("configsync: read file %s: %w", path, err)
	}
	return c, nil
}

// maybeGunzip returns a reader that decompresses br if it starts with the
// gzip magic number, and br itself otherwise.
func maybeGunzip(br *bufio.Reader) (io.Reader, error) {
	magic, err := br.Peek(2)
	if err != nil || magic[0] != 0x1f || magic[1] != 0x8b {
		return br, nil // let the decoder report short or malformed input
	}
	return gzip.NewReader(br)
}

// FileSource is a Source that watches a config file, for standalone edges.
// It re-reads the file whenever its identity, size or modification time
// changes. Files that fail to read or decode are logged and skipped until
// they change again.
type FileSource struct {
	path string
	poll time.Duration
	log  *slog.Logger

	mu      sync.Mutex
	seen    os.FileInfo        // file last read; nil if none
	cur     *edgeconfig.Config // last config read successfully
	lastErr string             // last error logged, to avoid repeating it
}

// NewFileSource returns a FileSource for path that checks it every poll
// (default 1s if poll <= 0).
func NewFileSource(path string, poll time.Duration) *FileSource {
	if poll <= 0 {
		poll = defaultFilePoll
	}
	return &FileSource{
		path: path,
		poll: poll,
		log:  slog.Default().With("component", "configsync.file", "path", path),
	}
}

// Next returns the file's config once it is newer than have, or ctx's error
// once ctx ends.
func (s *FileSource) Next(ctx context.Context, have Version) (*edgeconfig.Config, error) {
	tick := time.NewTicker(s.poll)
	defer tick.Stop()
	for {
		if c := s.check(); c != nil && have.OlderThan(c) {
			return c, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-tick.C:
		}
	}
}

// Report implements Source. A file has no one to report to, so it does
// nothing.
func (s *FileSource) Report(context.Context, Status) error { return nil }

// check re-reads the file if it changed and returns the latest good config.
func (s *FileSource) check() *edgeconfig.Config {
	s.mu.Lock()
	defer s.mu.Unlock()
	fi, err := os.Stat(s.path)
	if err != nil {
		s.seen = nil
		s.noteErr(err)
		return s.cur
	}
	if s.seen != nil && sameStamp(s.seen, fi) {
		return s.cur
	}
	s.seen = fi
	c, err := ReadFile(s.path)
	if err != nil {
		s.noteErr(err)
		return s.cur
	}
	s.lastErr = ""
	s.cur = c
	s.log.Info("config file loaded", "epoch", c.Epoch, "rev", c.Rev, "digest", c.Digest)
	return c
}

// noteErr logs err unless it repeats the previous one.
func (s *FileSource) noteErr(err error) {
	if msg := err.Error(); msg != s.lastErr {
		s.lastErr = msg
		s.log.Warn("config file skipped", "err", err)
	}
}

func sameStamp(a, b os.FileInfo) bool {
	return os.SameFile(a, b) && a.Size() == b.Size() && a.ModTime().Equal(b.ModTime())
}
