package configsync

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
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
	c, _, _, err := readFile(path, nil)
	return c, err
}

// ReadFileUnknown is ReadFile, and also returns the settings in the file
// that this build has no field for (edgeconfig.UnknownSettings): ignored
// ones if the config keeps them (Config.NewerContent), else ones that no
// digest covers and that are dropped.
func ReadFileUnknown(path string) (*edgeconfig.Config, []string, error) {
	var raw bytes.Buffer
	c, _, _, err := readFile(path, &raw)
	if err != nil {
		return nil, nil, err
	}
	return c, edgeconfig.UnknownSettings(raw.Bytes()), nil
}

// readFile is ReadFile; for a file that does not decode it also returns
// what its envelope says the config is (envOK false when it cannot be
// read; see decodeEnvelope). raw, if not nil, receives the encoding read.
func readFile(path string, raw io.Writer) (c *edgeconfig.Config, env Version, envOK bool, err error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, Version{}, false, fmt.Errorf("configsync: read file: %w", err)
	}
	defer f.Close()
	r, err := maybeGunzip(bufio.NewReader(f))
	if err != nil {
		return nil, Version{}, false, fmt.Errorf("configsync: read file %s: %w", path, err)
	}
	if raw != nil {
		r = io.TeeReader(r, raw)
	}
	c, env, envOK, err = decodeEnvelope(r)
	if err != nil {
		return nil, env, envOK, fmt.Errorf("configsync: read file %s: %w", path, err)
	}
	return c, env, envOK, nil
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

// FileSourceOptions configures a FileSource (NewFileSourceWith).
type FileSourceOptions struct {
	// Path is the config file. Required.
	Path string
	// Poll is how often the file is checked. Default 1s.
	Poll time.Duration
	// Logger receives the source's log lines (component
	// "configsync.file"). Default slog.Default() as it is when the source
	// is built.
	Logger *slog.Logger
	// Now is the clock of LastContact. Default time.Now.
	Now func() time.Time
}

// FileSource is a Source that watches a config file, for standalone edges.
// It re-reads the file whenever its identity, size or modification time
// changes.
//
// A file that cannot be read or decoded is logged and skipped (the last
// good config keeps being served) until it changes again. If it is still
// the same file at the next check (so not a file being written, whose
// size or modification time changes in between), Next returns a
// *RejectError for it once, naming the version its envelope gives, so the
// edge reports the rejection (Status.Rejected, Status.Error). The source
// is a ContactReporter: LastContact is the last check that found the file
// holding a good config, so an edge raises "stale" once the file has been
// missing, unreadable or undecodable for longer than its MaxStale, and the
// next good write clears it.
type FileSource struct {
	path string
	poll time.Duration
	log  *slog.Logger
	now  func() time.Time

	contact atomic.Int64 // unix nanos of the last check that found a good config; 0 = none

	mu       sync.Mutex
	seen     os.FileInfo        // file last read; nil if none
	seenOK   bool               // seen held a good config
	cur      *edgeconfig.Config // last config read successfully
	lastErr  string             // last error logged, to avoid repeating it
	badErr   *RejectError       // seen's rejection, reported once seen is found unchanged
	rejected *RejectError       // a rejection Next has yet to return; nil if none
}

// NewFileSource returns a FileSource for path that checks it every poll
// (default 1s if poll <= 0) and logs to slog.Default(). See
// NewFileSourceWith for the other options.
func NewFileSource(path string, poll time.Duration) *FileSource {
	return NewFileSourceWith(FileSourceOptions{Path: path, Poll: poll})
}

// NewFileSourceWith returns a FileSource configured by o.
func NewFileSourceWith(o FileSourceOptions) *FileSource {
	if o.Poll <= 0 {
		o.Poll = defaultFilePoll
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return &FileSource{
		path: o.Path,
		poll: o.Poll,
		log:  o.Logger.With("component", "configsync.file", "path", o.Path),
		now:  o.Now,
	}
}

// Next returns the file's config once it is newer than have, or ctx's error
// once ctx ends. A file that changed and cannot be read or decoded is
// returned once as a *RejectError (see FileSource).
func (s *FileSource) Next(ctx context.Context, have Version) (*edgeconfig.Config, error) {
	tick := time.NewTicker(s.poll)
	defer tick.Stop()
	for {
		c, rej := s.check(have)
		if c != nil {
			return c, nil
		}
		if rej != nil {
			return nil, rej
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

// LastContact returns when a check last found the file holding a good
// config (the one read last, unchanged, or a new one), or the zero time if
// none has. Checks run while Next runs. Implements ContactReporter.
func (s *FileSource) LastContact() time.Time {
	n := s.contact.Load()
	if n == 0 {
		return time.Time{}
	}
	return time.Unix(0, n)
}

// check re-reads the file if it changed. It returns the latest good config
// if it is newer than have, else a rejection Next has not returned yet
// (returned only once), else nothing.
func (s *FileSource) check(have Version) (*edgeconfig.Config, *RejectError) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.checkLocked()
	if s.cur != nil && have.OlderThan(s.cur) {
		return s.cur, nil
	}
	rej := s.rejected
	s.rejected = nil
	return nil, rej
}

func (s *FileSource) checkLocked() {
	fi, err := os.Stat(s.path)
	if err != nil {
		s.seen, s.seenOK, s.badErr = nil, false, nil
		s.noteErr(err)
		return
	}
	if s.seen != nil && sameStamp(s.seen, fi) {
		switch {
		case s.seenOK:
			s.touch() // the good config read last is still the file's
		case s.badErr != nil:
			// The same bad file as at the last check: not one being
			// written. Reported once.
			s.rejected, s.badErr = s.badErr, nil
		}
		return
	}
	s.seen = fi
	c, env, envOK, err := readFile(s.path, nil)
	if err != nil {
		s.seenOK, s.badErr = false, rejectError(err, env, envOK, nil)
		s.noteErr(err)
		return
	}
	s.seenOK, s.badErr = true, nil
	s.lastErr = ""
	s.cur = c
	s.touch()
	s.log.Info("config file loaded", "epoch", c.Epoch, "rev", c.Rev, "digest", c.Digest)
}

// touch records contact now.
func (s *FileSource) touch() { s.contact.Store(s.now().UnixNano()) }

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
