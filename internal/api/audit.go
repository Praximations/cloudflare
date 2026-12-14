package api

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Praximations/cloudflare/internal/model"
)

// The audit log (ARCHITECTURE.md §7): a hash-chained JSON Lines file, one
// entry per line, written with one write and one fsync per entry.
//
// Each entry carries prev, the hash of the entry before it (64 zeros for
// the first entry of a log), and hash = SHA-256(prev's 32 bytes || the
// entry's JSON with hash ""). Changing, inserting or removing a byte breaks
// the chain at that line (VerifyAuditLog, `platform audit verify`), unless
// every later hash is recomputed as well: the chain has no key, so anchor
// it by keeping the last hash elsewhere (it is logged at open, at rotation
// and at close).
//
// What is written:
//   - intent before, and outcome (with the status) after, every request
//     that needs a permission other than read and whose method is not GET
//     (fleet reads are reads); no intent, no change (503
//     audit_unavailable);
//   - auth_failure for a 401 or 403 of the API and a refused enrollment or
//     rotation, at most 10 per second (burst 20); the failures beyond are
//     counted in the next entry's "dropped";
//   - enroll and rotate for every accepted /edge/v1/enroll and
//     /edge/v1/rotate;
//   - token_reload (tokens per role) and token_reload_failed (the error).
//
// Request bodies are never written (they can hold private keys), nor are
// tokens. When a write would take the file past its size limit, the file
// is renamed to <path>.1 and a new file continues the chain: its first
// entry's prev is the last hash of the old one. The log never deletes an
// entry: it does not replace a <path>.1 that is still there. Archiving .1
// is the operator's job; until it is gone, a write that needs a rotation
// fails, so changes are refused (503). Otherwise anyone able to make
// entries (unauthenticated failures included) could flush the history by
// forcing two rotations.
//
// Every string of an entry is bounded by its size as written, JSON-encoded
// (json.Marshal writes '&', '<', '>', U+2028 and U+2029 as 6 bytes each,
// and control characters as up to 6), and made valid UTF-8; the method is
// a standard HTTP method or "OTHER" (sanitizeAuditEntry). An auth_failure
// entry, which anyone can cause, keeps the path without its query and has
// tighter bounds (failureCaps): a whole line stays within maxFailureEntry
// bytes whatever the request, so the auth-failure rate bounds how fast
// refusals fill the log.

// Audit log limits and defaults.
const (
	// DefaultAuditMaxBytes is the default size limit of the audit log
	// before it rotates.
	DefaultAuditMaxBytes = 256 << 20
	// AuditFileName is the default name of the audit log (next to the
	// store file in `platform control`).
	AuditFileName = "audit.jsonl"
	// AuditFailureRate and AuditFailureBurst bound the auth_failure
	// entries: a token bucket of AuditFailureBurst refilled at
	// AuditFailureRate per second.
	AuditFailureRate  = 10
	AuditFailureBurst = 20
	// MaxAuditLine bounds a line read back (at open and by the verifier).
	MaxAuditLine = 1 << 20

	// maxAuditField bounds every string of an entry (paths, reasons), in
	// bytes as written (JSON-encoded, without the quotes).
	maxAuditField = 2048
	// maxFailurePath bounds the path of an auth_failure entry (no query),
	// in bytes as written; failureCaps bounds its other strings.
	maxFailurePath = 256
	// maxFailureEntry bounds a whole auth_failure line, newline included,
	// whatever the request (TestAuditFailureEntryBound checks the sum of
	// failureCaps and the fixed fields against it).
	maxFailureEntry = 1 << 10
	// auditTruncated ends a string the log cut to its bound.
	auditTruncated = "...(truncated)"
	// auditOtherMethod stands for a method that is not a standard one.
	auditOtherMethod = "OTHER"
)

// Audit entry kinds.
const (
	AuditIntent            = "intent"
	AuditOutcome           = "outcome"
	AuditAuthFailure       = "auth_failure"
	AuditTokenReload       = "token_reload"
	AuditTokenReloadFailed = "token_reload_failed"
	AuditEnroll            = "enroll"
	AuditRotate            = "rotate"
)

// auditKinds are the kinds the verifier accepts.
var auditKinds = map[string]bool{
	AuditIntent: true, AuditOutcome: true, AuditAuthFailure: true,
	AuditTokenReload: true, AuditTokenReloadFailed: true, AuditEnroll: true, AuditRotate: true,
}

// AuditEntry is one line of the audit log. The field order is fixed by
// the struct, so the JSON of an entry is canonical.
type AuditEntry struct {
	Seq  uint64 `json:"seq"`
	Time string `json:"time"` // RFC 3339, nanoseconds, UTC
	Kind string `json:"kind"`
	// Principal is the token's name ("token:<index>" for a legacy token),
	// "join:<join token id>" or "node:<node id>" for the edge endpoints;
	// empty for an unknown token.
	Principal string `json:"principal,omitempty"`
	Role      string `json:"role,omitempty"`
	// Method is a standard HTTP method or "OTHER".
	Method string `json:"method,omitempty"`
	// Path is the request URI with its query (auth_failure: the escaped
	// path without it, at most 256 bytes as written).
	Path   string `json:"path,omitempty"`
	Remote string `json:"remote,omitempty"` // the client's IP
	// RequestID is also the X-Request-ID response header.
	RequestID string `json:"request_id,omitempty"`
	Status    int    `json:"status,omitempty"`
	// Dropped counts the authentication failures not recorded (rate
	// limit) since the last entry written.
	Dropped uint64 `json:"dropped,omitempty"`
	// Node is the node an enrollment created.
	Node string `json:"node,omitempty"`
	// Reason says why: an auth_failure's cause (missing_token,
	// invalid_token, token_expired, forbidden, enroll_refused,
	// rotate_refused) or a token_reload_failed's error.
	Reason string `json:"reason,omitempty"`
	// Counts are a token_reload's tokens per role.
	Counts map[string]int `json:"counts,omitempty"`
	Prev   string         `json:"prev"`
	Hash   string         `json:"hash"`
}

// AuditOptions configures OpenAuditLog.
type AuditOptions struct {
	// MaxBytes is the size at which the file rotates. Default
	// DefaultAuditMaxBytes.
	MaxBytes int64
	// Now is the clock of entry times and of the auth_failure rate limit.
	// Default time.Now.
	Now func() time.Time
	// Logger defaults to slog.Default().
	Logger *slog.Logger
}

// auditFile is what the log writes to (an *os.File; tests inject faults).
type auditFile interface {
	io.Writer
	Sync() error
	Truncate(size int64) error
	Close() error
}

// AuditLog appends hash-chained entries to a file. It is safe for
// concurrent use; entries are written one at a time.
type AuditLog struct {
	path string
	max  int64
	now  func() time.Time
	log  *slog.Logger

	mu      sync.Mutex
	f       auditFile // nil after a failed reopen (retried) or Close
	closed  bool
	size    int64 // bytes of complete entries in f
	seq     uint64
	last    [sha256.Size]byte
	broken  bool   // the last write failed: truncate to size before the next
	dropped uint64 // auth failures not written since the last entry
	tokens  float64
	refill  time.Time
}

// OpenAuditLog opens (or creates, mode 0600) the audit log at path and
// resumes its chain from its last entry. A last line cut short by a crash
// (no newline) is an entry whose write never completed, so no change
// followed it: it is truncated away, with a warning. A last line that is
// not a valid entry is an error.
func OpenAuditLog(path string, o AuditOptions) (*AuditLog, error) {
	if o.MaxBytes <= 0 {
		o.MaxBytes = DefaultAuditMaxBytes
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	a := &AuditLog{path: path, max: o.MaxBytes, now: o.Now, log: o.Logger.With("component", "audit")}
	f, err := openAuditFile(path)
	if err != nil {
		return nil, fmt.Errorf("api: audit log: %w", err)
	}
	size, seq, last, err := a.resume(f)
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("api: audit log %s: %w", path, err)
	}
	a.f, a.size, a.seq, a.last = f, size, seq, last
	a.tokens, a.refill = AuditFailureBurst, o.Now()
	a.log.Info("audit log opened", "file", path, "seq", seq, "last_hash", hex.EncodeToString(last[:]))
	return a, nil
}

// openAuditFile opens path for appending, creating it with mode 0600.
func openAuditFile(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	return f, nil
}

// resume reads the last entry of f, truncating an incomplete last line,
// and returns the size of the complete entries, the last seq and hash. A
// file without an entry continues the chain of path.1 when there is one:
// a rotation renamed the log, and the first write to the new file never
// completed (a crash, a full disk).
func (a *AuditLog) resume(f *os.File) (int64, uint64, [sha256.Size]byte, error) {
	var zero [sha256.Size]byte
	fi, err := f.Stat()
	if err != nil {
		return 0, 0, zero, err
	}
	size := fi.Size()
	line, keep, err := lastAuditLine(f, size)
	if err != nil {
		return 0, 0, zero, err
	}
	if keep < size {
		a.log.Warn("audit log: removing an incomplete last entry (a write cut short)", "file", a.path, "bytes", size-keep)
		if err := f.Truncate(keep); err != nil {
			return 0, 0, zero, err
		}
		if err := f.Sync(); err != nil {
			return 0, 0, zero, err
		}
		size = keep
	}
	if line == nil {
		seq, last, err := rotatedHead(a.path + ".1")
		if err != nil {
			return 0, 0, zero, err
		}
		if seq > 0 {
			a.log.Info("audit log: the file is empty; continuing the chain of the rotated file", "file", a.path,
				"rotated", a.path+".1", "seq", seq, "last_hash", hex.EncodeToString(last[:]))
		}
		return 0, seq, last, nil
	}
	e, sum, err := checkAuditLine(line)
	if err != nil {
		return 0, 0, zero, fmt.Errorf("the last entry is not valid: %w", err)
	}
	return size, e.Seq, sum, nil
}

// lastAuditLine returns the last complete line among the first size bytes
// of f, without its newline (nil when there is none), and the size of the
// complete lines: less than size when the last line has no newline.
func lastAuditLine(f io.ReaderAt, size int64) ([]byte, int64, error) {
	if size == 0 {
		return nil, 0, nil
	}
	// The tail holds an incomplete line and the complete line before it:
	// lines are at most MaxAuditLine.
	from := max(0, size-2*(int64(MaxAuditLine)+1))
	tail := make([]byte, size-from)
	if _, err := f.ReadAt(tail, from); err != nil {
		return nil, 0, err
	}
	keep := size
	if tail[len(tail)-1] != '\n' {
		i := bytes.LastIndexByte(tail, '\n')
		if i < 0 && from > 0 {
			return nil, 0, fmt.Errorf("the last line is longer than %d bytes", MaxAuditLine)
		}
		keep, tail = from+int64(i+1), tail[:i+1]
	}
	if len(tail) == 0 {
		return nil, keep, nil
	}
	body := tail[:len(tail)-1]
	start := bytes.LastIndexByte(body, '\n') + 1
	if start == 0 && from > 0 {
		return nil, 0, fmt.Errorf("the last line is longer than %d bytes", MaxAuditLine)
	}
	return body[start:], keep, nil
}

// rotatedHead returns the seq and hash of the last entry of the rotated
// log at path; zero when it does not exist or holds no entry. It never
// changes the file: an incomplete or invalid last entry is an error.
func rotatedHead(path string) (uint64, [sha256.Size]byte, error) {
	var zero [sha256.Size]byte
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, zero, nil
	}
	if err != nil {
		return 0, zero, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return 0, zero, err
	}
	if !fi.Mode().IsRegular() {
		return 0, zero, fmt.Errorf("%s is not a regular file", path)
	}
	line, keep, err := lastAuditLine(f, fi.Size())
	switch {
	case err != nil:
		return 0, zero, fmt.Errorf("%s: %w", path, err)
	case keep < fi.Size():
		return 0, zero, fmt.Errorf("%s: the last entry is incomplete", path)
	case line == nil:
		return 0, zero, nil
	}
	e, sum, err := checkAuditLine(line)
	if err != nil {
		return 0, zero, fmt.Errorf("%s: the last entry is not valid: %w", path, err)
	}
	return e.Seq, sum, nil
}

// Head returns the seq and hash of the last entry written.
func (a *AuditLog) Head() (uint64, string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.seq, hex.EncodeToString(a.last[:])
}

// Close closes the file; later writes fail.
func (a *AuditLog) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return nil
	}
	a.closed = true
	if a.f == nil {
		return nil
	}
	err := a.f.Close()
	a.f = nil
	a.log.Info("audit log closed", "file", a.path, "seq", a.seq, "last_hash", hex.EncodeToString(a.last[:]))
	return err
}

// write appends e (seq, time, prev, hash and dropped are filled in).
func (a *AuditLog) write(e AuditEntry) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.writeLocked(&e)
}

// authFailure appends e if the auth-failure rate limit allows it, and
// counts it as dropped otherwise. It reports whether e was written.
func (a *AuditLog) authFailure(e AuditEntry) (bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	if el := now.Sub(a.refill); el > 0 {
		a.tokens = min(AuditFailureBurst, a.tokens+el.Seconds()*AuditFailureRate)
		a.refill = now
	}
	if a.tokens < 1 {
		a.dropped++
		return false, nil
	}
	a.tokens--
	if err := a.writeLocked(&e); err != nil {
		a.dropped++
		return false, err
	}
	return true, nil
}

func (a *AuditLog) writeLocked(e *AuditEntry) error {
	if a.closed {
		return errors.New("api: audit log closed")
	}
	if a.f == nil { // a reopen after a rotation failed; try again
		f, err := openAuditFile(a.path)
		if err != nil {
			return fmt.Errorf("api: audit log: reopen: %w", err)
		}
		fi, err := f.Stat()
		if err != nil {
			_ = f.Close()
			return fmt.Errorf("api: audit log: reopen: %w", err)
		}
		a.f, a.size = f, fi.Size()
	}
	if a.broken { // the last write may have left part of a line
		if err := a.f.Truncate(a.size); err != nil {
			return fmt.Errorf("api: audit log: repair after a failed write: %w", err)
		}
	}
	e.Seq = a.seq + 1
	e.Time = a.now().UTC().Format(time.RFC3339Nano)
	e.Dropped = a.dropped
	e.Prev = hex.EncodeToString(a.last[:])
	sanitizeAuditEntry(e)
	line, sum, err := encodeAuditEntry(e, a.last)
	if err != nil {
		return err
	}
	if a.size > 0 && a.size+int64(len(line)) > a.max {
		if err := a.rotateLocked(); err != nil {
			return fmt.Errorf("api: audit log: rotate: %w", err)
		}
	}
	if _, err := a.f.Write(line); err != nil {
		a.broken = true
		return fmt.Errorf("api: audit log: write: %w", err)
	}
	if err := a.f.Sync(); err != nil {
		a.broken = true
		return fmt.Errorf("api: audit log: sync: %w", err)
	}
	a.size += int64(len(line))
	a.seq, a.last, a.dropped, a.broken = e.Seq, sum, 0, false
	return nil
}

// rotateLocked renames the file to path.1 and starts a new one. It never
// replaces a path.1 that is still there (the operator has not archived it):
// that is an error, and the file is left as it is.
func (a *AuditLog) rotateLocked() error {
	old := a.path + ".1"
	if _, err := os.Lstat(old); err == nil {
		return fmt.Errorf("the log is full and %s is still there: archive or remove it (the log never overwrites it)", old)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := a.f.Close(); err != nil {
		a.f = nil
		return err
	}
	a.f = nil
	if err := os.Rename(a.path, old); err != nil {
		return err
	}
	syncDir(filepath.Dir(a.path))
	f, err := openAuditFile(a.path)
	if err != nil {
		return err
	}
	a.f, a.size, a.broken = f, 0, false
	a.log.Warn("audit log rotated; the new file continues the chain", "file", a.path, "rotated_to", old,
		"seq", a.seq, "last_hash", hex.EncodeToString(a.last[:]),
		"action", "archive or remove "+old+" before this file is full: the log never overwrites it, and refuses changes until it is gone")
	return nil
}

// syncDir makes a rename in dir durable (best effort).
func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}

// failureCaps bound the strings of an auth_failure entry, in bytes as
// written (JSON-encoded, without the quotes): with the fixed fields a line
// stays within maxFailureEntry. Names are at most 64 bytes ("join:" or
// "node:" and 64 for the edge endpoints), a remote address is an IP and a
// request ID 16 hex digits; a method is at most 7 bytes (auditMethod).
var failureCaps = struct{ principal, role, path, remote, requestID, node, reason int }{
	principal: 80, role: 16, path: maxFailurePath, remote: 64, requestID: 32, node: 80, reason: 32,
}

// sanitizeAuditEntry bounds the strings of e by their JSON-encoded size
// (failureCaps for an auth_failure, which anyone can cause; maxAuditField
// otherwise), makes them valid UTF-8, so that an entry's JSON reads back
// to the same bytes, and maps a method that is not a standard one to
// "OTHER". An auth_failure carries no counts.
func sanitizeAuditEntry(e *AuditEntry) {
	e.Method = auditMethod(e.Method)
	if e.Kind == AuditAuthFailure {
		c := failureCaps
		e.Counts = nil
		for _, f := range []struct {
			p   *string
			max int
		}{
			{&e.Principal, c.principal}, {&e.Role, c.role}, {&e.Path, c.path}, {&e.Remote, c.remote},
			{&e.RequestID, c.requestID}, {&e.Node, c.node}, {&e.Reason, c.reason},
		} {
			*f.p = capJSON(*f.p, f.max)
		}
		return
	}
	for _, p := range []*string{&e.Principal, &e.Role, &e.Path, &e.Remote, &e.RequestID, &e.Node, &e.Reason} {
		*p = capJSON(*p, maxAuditField)
	}
}

// auditMethod returns m when it is a standard HTTP method (or empty), else
// "OTHER": a client may send any token as its method, and the log keeps no
// client-chosen text it does not need.
func auditMethod(m string) string {
	switch m {
	case "", http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch,
		http.MethodDelete, http.MethodConnect, http.MethodOptions, http.MethodTrace:
		return m
	}
	return auditOtherMethod
}

// capJSON returns s made valid UTF-8 (a run of invalid bytes becomes '?')
// and cut at a rune boundary so that json.Marshal writes it in at most
// bound bytes (without the quotes); a cut string ends with auditTruncated,
// within the bound. bound must exceed len(auditTruncated).
func capJSON(s string, bound int) string {
	cut := false
	// Every rune is written in at least its own size, so a string that
	// fits is at most bound bytes once valid: past 4*bound (room for
	// invalid runs, which shrink to one byte) the rest is never looked at.
	if lim := 4*bound + utf8.UTFMax; len(s) > lim {
		s, cut = s[:lim], true
	}
	s = strings.ToValidUTF8(s, "?")
	if !cut && encodedLen(s) <= bound {
		return s
	}
	budget, n, end := bound-len(auditTruncated), 0, 0
	for i, r := range s {
		l := jsonRuneLen(r)
		if n+l > budget {
			break
		}
		n, end = n+l, i+utf8.RuneLen(r)
	}
	// The encoder has the last word: should it ever escape more than
	// jsonRuneLen counts, cut further rather than exceed the bound.
	for end > 0 && encodedLen(s[:end]+auditTruncated) > bound {
		_, size := utf8.DecodeLastRuneInString(s[:end])
		end -= size
	}
	return s[:end] + auditTruncated
}

// jsonRuneLen returns the size of the valid rune r as json.Marshal writes
// it inside a string: '"' and '\\' and \b \f \n \r \t take 2 bytes; other
// control characters, '<', '>', '&', U+2028 and U+2029 take 6 (\uXXXX);
// everything else its UTF-8 size. TestJSONRuneLen checks it against
// json.Marshal.
func jsonRuneLen(r rune) int {
	switch {
	case r == '"' || r == '\\' || r == '\b' || r == '\f' || r == '\n' || r == '\r' || r == '\t':
		return 2
	case r < 0x20 || r == '<' || r == '>' || r == '&' || r == '\u2028' || r == '\u2029':
		return 6
	}
	return utf8.RuneLen(r)
}

// encodedLen returns the size of s as json.Marshal writes it, without the
// quotes.
func encodedLen(s string) int {
	b, err := json.Marshal(s)
	if err != nil { // never for a string
		return int(^uint(0) >> 1)
	}
	return len(b) - 2
}

// encodeAuditEntry returns e's line (with its newline) and hash, chained
// to prev. e.Hash is set.
func encodeAuditEntry(e *AuditEntry, prev [sha256.Size]byte) ([]byte, [sha256.Size]byte, error) {
	e.Hash = ""
	unhashed, err := json.Marshal(e)
	if err != nil {
		return nil, [sha256.Size]byte{}, err
	}
	sum := chainHash(prev, unhashed)
	e.Hash = hex.EncodeToString(sum[:])
	line, err := json.Marshal(e)
	if err != nil {
		return nil, [sha256.Size]byte{}, err
	}
	return append(line, '\n'), sum, nil
}

// chainHash is SHA-256(prev || unhashed).
func chainHash(prev [sha256.Size]byte, unhashed []byte) [sha256.Size]byte {
	h := sha256.New()
	h.Write(prev[:])
	h.Write(unhashed)
	var out [sha256.Size]byte
	h.Sum(out[:0])
	return out
}

// checkAuditLine parses one line (without its newline) and checks that it
// is a canonical entry whose hash matches its own prev. It returns the
// entry and its hash.
func checkAuditLine(line []byte) (AuditEntry, [sha256.Size]byte, error) {
	var e AuditEntry
	var zero [sha256.Size]byte
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&e); err != nil {
		return e, zero, errors.New("not a valid entry (malformed JSON or an unknown field)")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return e, zero, errors.New("data after the entry")
	}
	if canon, err := json.Marshal(e); err != nil || !bytes.Equal(canon, line) {
		return e, zero, errors.New("the line is not the entry's canonical JSON (edited?)")
	}
	if !auditKinds[e.Kind] {
		return e, zero, fmt.Errorf("unknown kind %q", e.Kind)
	}
	if _, err := time.Parse(time.RFC3339Nano, e.Time); err != nil {
		return e, zero, errors.New("time is not RFC 3339")
	}
	var prev [sha256.Size]byte
	if len(e.Prev) != 2*sha256.Size {
		return e, zero, errors.New("prev is not a SHA-256 in hex")
	}
	if _, err := hex.Decode(prev[:], []byte(e.Prev)); err != nil {
		return e, zero, errors.New("prev is not a SHA-256 in hex")
	}
	c := e
	c.Hash = ""
	unhashed, err := json.Marshal(c)
	if err != nil {
		return e, zero, err
	}
	sum := chainHash(prev, unhashed)
	if hex.EncodeToString(sum[:]) != e.Hash {
		return e, zero, errors.New("hash does not match the entry")
	}
	return e, sum, nil
}

// AuditVerifyResult is what VerifyAuditLog found.
type AuditVerifyResult struct {
	Entries  int
	FirstSeq uint64
	LastSeq  uint64
	// LastHash is the hash of the last entry (prev when there is none):
	// the -prev of the file that continues this one after a rotation.
	LastHash string
}

// AuditChainError is where and why an audit log's chain breaks.
type AuditChainError struct {
	Line   int
	Reason string
}

func (e *AuditChainError) Error() string { return fmt.Sprintf("line %d: %s", e.Line, e.Reason) }

// VerifyAuditLog reads an audit log and recomputes its chain from prev (64
// zero bytes for a log that starts a chain; the last hash of audit.jsonl.1
// for the file that continues it). Every line must be a complete entry in
// canonical form whose prev is the previous entry's hash, whose seq follows
// the previous one's (and is 1 for the first entry of a chain), and whose
// hash matches. A break is an *AuditChainError naming the first bad line.
func VerifyAuditLog(r io.Reader, prev [sha256.Size]byte) (AuditVerifyResult, error) {
	res := AuditVerifyResult{LastHash: hex.EncodeToString(prev[:])}
	br := bufio.NewReaderSize(r, 64<<10)
	var zero [sha256.Size]byte
	for n := 1; ; n++ {
		line, err := readAuditLine(br)
		if errors.Is(err, io.EOF) && len(line) == 0 {
			return res, nil
		}
		switch {
		case errors.Is(err, errLongLine):
			return res, &AuditChainError{Line: n, Reason: fmt.Sprintf("longer than %d bytes", MaxAuditLine)}
		case errors.Is(err, io.EOF):
			return res, &AuditChainError{Line: n, Reason: "incomplete last line (no newline)"}
		case err != nil:
			return res, err
		}
		e, sum, cerr := checkAuditLine(line)
		if cerr != nil {
			return res, &AuditChainError{Line: n, Reason: cerr.Error()}
		}
		if e.Prev != res.LastHash {
			reason := "prev is not the previous entry's hash"
			if n == 1 {
				reason = "prev is not the expected start of the chain (a rotated log continues from the last hash of its .1 file: use -prev)"
			}
			return res, &AuditChainError{Line: n, Reason: reason}
		}
		switch {
		case n == 1 && prev == zero && e.Seq != 1:
			return res, &AuditChainError{Line: n, Reason: fmt.Sprintf("seq %d: a chain starts at 1", e.Seq)}
		case n > 1 && e.Seq != res.LastSeq+1:
			return res, &AuditChainError{Line: n, Reason: fmt.Sprintf("seq %d does not follow %d", e.Seq, res.LastSeq)}
		}
		if n == 1 {
			res.FirstSeq = e.Seq
		}
		res.Entries++
		res.LastSeq, res.LastHash = e.Seq, hex.EncodeToString(sum[:])
	}
}

var errLongLine = errors.New("line too long")

// readAuditLine returns the next line without its newline; io.EOF with
// the bytes of a last line that has none.
func readAuditLine(br *bufio.Reader) ([]byte, error) {
	var buf []byte
	for {
		chunk, err := br.ReadSlice('\n')
		buf = append(buf, chunk...)
		if len(buf) > MaxAuditLine+1 {
			return nil, errLongLine
		}
		switch {
		case err == nil:
			return buf[:len(buf)-1], nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		default:
			return buf, err
		}
	}
}

// ---- request hooks -------------------------------------------------------------

// newRequestID returns 16 random hex characters.
func newRequestID() string {
	var b [8]byte
	_, _ = rand.Read(b[:]) // never fails (crypto/rand, Go 1.24)
	return hex.EncodeToString(b[:])
}

// auditPath is the request's path with its query.
func auditPath(r *http.Request) string { return r.URL.RequestURI() }

// failurePath is the path of a refused request for its auth_failure entry:
// the escaped path without the query. Anyone can make these entries (at the
// auth-failure rate), so sanitizeAuditEntry keeps at most maxFailurePath
// bytes of it as written, once the rate limit let the entry through.
func failurePath(r *http.Request) string { return r.URL.EscapedPath() }

// audited runs h, a call that changes something, between an intent and an
// outcome entry. Without an audit log it just runs h. When the intent
// cannot be written the call is refused with 503 audit_unavailable and h
// does not run; a failed outcome write is logged (and the log repairs its
// file at the next write).
func (s *server) audited(w http.ResponseWriter, r *http.Request, p Principal, h http.HandlerFunc) {
	if s.audit == nil {
		h(w, r)
		return
	}
	id := newRequestID()
	w.Header().Set("X-Request-ID", id)
	base := AuditEntry{
		Principal: p.Name, Role: string(p.Role), Method: r.Method, Path: auditPath(r),
		Remote: remoteIP(r), RequestID: id,
	}
	intent := base
	intent.Kind = AuditIntent
	if err := s.audit.write(intent); err != nil {
		s.log.Error("audit log write failed: refusing the change", "err", err, "method", r.Method, "path", r.URL.Path, "request_id", id)
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "the audit log cannot be written; changes are refused until it can (reads still work)", nil)
		return
	}
	rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
	defer func() {
		v := recover()
		out := base
		out.Kind, out.Status = AuditOutcome, rec.status
		if v != nil {
			out.Status = http.StatusInternalServerError
		}
		if err := s.audit.write(out); err != nil {
			s.log.Error("audit log: the outcome of a change could not be written", "err", err,
				"method", r.Method, "path", r.URL.Path, "status", out.Status, "request_id", id)
		}
		if v != nil {
			panic(v) // net/http's own recovery, as without the audit log
		}
	}()
	h(rec, r)
}

// auditAuthFailure writes a rate-limited auth_failure entry for a refused
// request (status 401 or 403) and sets its X-Request-ID.
func (s *server) auditAuthFailure(w http.ResponseWriter, r *http.Request, p Principal, status int, reason string) {
	if s.audit == nil {
		return
	}
	id := newRequestID()
	w.Header().Set("X-Request-ID", id)
	_, err := s.audit.authFailure(AuditEntry{
		Kind: AuditAuthFailure, Principal: p.Name, Role: string(p.Role), Method: r.Method, Path: failurePath(r),
		Remote: remoteIP(r), RequestID: id, Status: status, Reason: reason,
	})
	if err != nil {
		s.log.Error("audit log: an authentication failure could not be recorded", "err", err)
	}
}

// edgeNote carries what an edge endpoint learned about its caller to
// auditEdge.
type edgeNote struct {
	principal string
	node      string
}

type edgeNoteKey struct{}

// noteEdge records the caller (and the enrolled node, if any) of an edge
// endpoint for its audit entry. Empty values leave the note unchanged.
func noteEdge(r *http.Request, principal, node string) {
	n, ok := r.Context().Value(edgeNoteKey{}).(*edgeNote)
	if !ok {
		return
	}
	if principal != "" {
		n.principal = principal
	}
	if node != "" {
		n.node = node
	}
}

// auditEdge audits an edge endpoint (enroll or rotate): an entry of kind
// for every accepted call, and a rate-limited auth_failure ("<kind>_refused")
// for every refused one. Edges are not refused when the audit log cannot
// be written: the error is logged.
func (s *server) auditEdge(kind string, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.audit == nil {
			h(w, r)
			return
		}
		id := newRequestID()
		w.Header().Set("X-Request-ID", id)
		note := &edgeNote{}
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		h(rec, r.WithContext(context.WithValue(r.Context(), edgeNoteKey{}, note)))
		noteAccess(r, note.principal, "")
		e := AuditEntry{
			Kind: kind, Principal: note.principal, Method: r.Method, Path: auditPath(r),
			Remote: remoteIP(r), RequestID: id, Status: rec.status, Node: note.node,
		}
		if rec.status >= 300 {
			e.Kind, e.Reason, e.Node, e.Path = AuditAuthFailure, kind+"_refused", "", failurePath(r)
			if _, err := s.audit.authFailure(e); err != nil {
				s.log.Error("audit log: a refused edge call could not be recorded", "err", err)
			}
			return
		}
		if err := s.audit.write(e); err != nil {
			s.log.Error("audit log: an edge call could not be recorded", "err", err, "kind", kind, "principal", e.Principal)
		}
	}
}

// joinPrincipal names the caller of an enrollment by the join token's ID
// (the part before the dot), never its secret. A token that does not look
// like a join token is "join:?".
func joinPrincipal(token string) string {
	id, _, ok := strings.Cut(token, ".")
	if !ok || !strings.HasPrefix(id, model.PrefixJoinToken+"_") || !validTokenName(id) {
		return "join:?"
	}
	return "join:" + id
}

// nodePrincipal names the caller of a rotation by its node ID; an ID that
// is not plausible is "node:?".
func nodePrincipal(id string) string {
	if len(id) > MaxTokenNameLen || id == "" {
		return "node:?"
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '.' || c == '_' || c == '-') {
			return "node:?"
		}
	}
	return "node:" + id
}
