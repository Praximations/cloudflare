package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Admin API tokens (ARCHITECTURE.md §7).
//
// A token file is in one of two formats, told apart by its first line that
// is neither blank nor a '#' comment:
//
//   - Legacy: that line does not start with '{'. The whole file, trimmed,
//     is ONE token with role admin, named "token:<index>" after the file's
//     position among the token files (as before roles existed).
//   - v2: that line starts with '{'. Every non-blank, non-comment line is
//     one JSON object, unknown fields rejected:
//
//     {"name":"ci-deploy","sha256":"<64 lowercase hex>","role":"editor","zones":["zn_..."],"expires":"2027-06-30T00:00:00Z"}
//
//     The file holds only the SHA-256 of each token, never the token. A
//     file of comments only is a v2 file with no token (the way to revoke
//     every token of a file); an empty file is an error.
//
// The detection fails closed: a UTF-8 byte order mark at the start of a
// file is ignored (it would hide a v2 file's '{'), and a legacy token must
// be printable ASCII without spaces, quotes, braces or brackets, so a
// damaged v2 file (a JSON array, a quoted line) is an error, never an admin
// token whose secret is the file's text.
//
// Secrets never appear in an error or a log line: errors name the file, the
// line and the rule broken, never the line's content.

// Limits of token files.
const (
	// MaxTokenFileBytes bounds one token file.
	MaxTokenFileBytes = 1 << 20
	// MaxTokens bounds the tokens of all files together.
	MaxTokens = 1000
	// MaxTokenZones bounds the zones of one token.
	MaxTokenZones = 100
	// MaxTokenNameLen bounds a token name (and a zone ID in a token file).
	MaxTokenNameLen = 64
	// MaxLegacyTokenLen bounds a legacy token.
	MaxLegacyTokenLen = 4096
	// DefaultTokenReload is how often a TokenStore polls its files.
	DefaultTokenReload = 5 * time.Second

	// minLegacyTokenLen: a shorter legacy token logs a warning at load.
	minLegacyTokenLen = 32
	// expiryWarning is how long before its expiry a token logs a warning,
	// at most once per expiryWarnEvery per token name.
	expiryWarning   = 7 * 24 * time.Hour
	expiryWarnEvery = 24 * time.Hour
)

// Role is what an admin token may do (see Role.Allows).
type Role string

// Roles.
const (
	// RoleViewer reads; zone-scoped when the token names zones.
	RoleViewer Role = "viewer"
	// RoleEditor reads and changes its zones only (zones are required).
	RoleEditor Role = "editor"
	// RoleOperator reads, changes every zone and the global objects
	// (pools, lists, tunnels, zone creation and deletion).
	RoleOperator Role = "operator"
	// RoleApprover reads and approves or aborts staged rollouts.
	RoleApprover Role = "approver"
	// RoleAdmin may do everything, including the fleet (join tokens and
	// nodes) and routes missing from the permission table.
	RoleAdmin Role = "admin"
)

// Permission is what a route needs (the permission table in auth.go).
type Permission string

// Permissions.
const (
	PermRead        Permission = "read"
	PermZoneWrite   Permission = "zone_write"
	PermGlobalWrite Permission = "global_write"
	PermFleet       Permission = "fleet"
	PermRollout     Permission = "rollout"
)

// Roles lists the roles.
func Roles() []Role {
	return []Role{RoleViewer, RoleEditor, RoleApprover, RoleOperator, RoleAdmin}
}

// Valid reports whether r is a known role.
func (r Role) Valid() bool { return slices.Contains(Roles(), r) }

// Allows reports whether the role grants p. Admin grants everything,
// including the admin-only permission of unmapped routes; an unknown role
// grants nothing. Zone scope is checked separately (Principal).
func (r Role) Allows(p Permission) bool {
	switch r {
	case RoleAdmin:
		return true
	case RoleViewer:
		return p == PermRead
	case RoleEditor:
		return p == PermRead || p == PermZoneWrite
	case RoleOperator:
		return p == PermRead || p == PermZoneWrite || p == PermGlobalWrite
	case RoleApprover:
		return p == PermRead || p == PermRollout
	}
	return false
}

// TokenSpec is one admin token: its name, the SHA-256 of its secret, its
// role, its zones and its expiry.
type TokenSpec struct {
	// Name identifies the token in logs, the audit log and
	// Principal.Name. ParseTokenFile leaves it empty for a legacy token;
	// a TokenStore names it "token:<file index>".
	Name string
	// SHA256 is the digest of the token.
	SHA256 [sha256.Size]byte
	Role   Role
	// Zones are the zone IDs a viewer or editor is limited to. Empty: a
	// global viewer (an editor always has zones).
	Zones []string
	// Expires is when the token stops working; zero: never.
	Expires time.Time
}

// tokenLine is one line of a v2 token file. Zones stays raw so that a
// present but empty list ([] or null) is told apart from an absent one.
type tokenLine struct {
	Name    string          `json:"name"`
	SHA256  string          `json:"sha256"`
	Role    Role            `json:"role"`
	Zones   json.RawMessage `json:"zones,omitempty"`
	Expires string          `json:"expires,omitempty"`
}

// TokenLine returns the v2 token file line (without a newline) of a token
// named name with this role, zones and expiry (zero: none), holding the
// SHA-256 of token. It checks the line as ParseTokenFile does.
func TokenLine(name, token string, role Role, zones []string, expires time.Time) ([]byte, error) {
	sum := sha256.Sum256([]byte(token))
	l := tokenLine{Name: name, SHA256: hex.EncodeToString(sum[:]), Role: role}
	if len(zones) > 0 { // no zones: the field is left out
		z, err := json.Marshal(zones)
		if err != nil {
			return nil, err
		}
		l.Zones = z
	}
	if !expires.IsZero() {
		l.Expires = expires.UTC().Format(time.RFC3339)
	}
	b, err := json.Marshal(l)
	if err != nil {
		return nil, err
	}
	if _, err := parseTokenLine(string(b)); err != nil { // the parser's own rules
		return nil, err
	}
	return b, nil
}

// ParseTokenFile parses a token file, legacy or v2 (see the package
// comment above), and validates every token:
//   - name: 1-64 characters of [a-z0-9._-], unique in the file;
//   - sha256: 64 lowercase hex digits, unique in the file;
//   - role: viewer, editor, operator, approver or admin;
//   - zones: only for viewer and editor, at most MaxTokenZones IDs of
//     [a-z0-9._-], no duplicate; an editor needs at least one, and a
//     present but empty list ([] or null) is an error (an empty selector
//     never means "all": a global viewer leaves zones out);
//   - expires: optional, RFC 3339.
//
// A file holds at most MaxTokenFileBytes and MaxTokens tokens.
func ParseTokenFile(data []byte) ([]TokenSpec, error) {
	specs, _, err := parseTokenFile(data)
	return specs, err
}

// parseTokenFile is ParseTokenFile; it also returns the length of a legacy
// token (0 for a v2 file).
func parseTokenFile(data []byte) ([]TokenSpec, int, error) {
	if len(data) > MaxTokenFileBytes {
		return nil, 0, fmt.Errorf("the file exceeds %d bytes", MaxTokenFileBytes)
	}
	// A UTF-8 byte order mark (some Windows editors write one) is not
	// content: left in place it would hide a v2 file's '{'.
	data = bytes.TrimPrefix(data, []byte(utf8BOM))
	first, blank := "", true // the first line that is neither blank nor a comment
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		blank = false
		if !strings.HasPrefix(line, "#") {
			first = line
			break
		}
	}
	switch {
	case blank:
		return nil, 0, errors.New("the file is empty")
	case first == "":
		return nil, 0, nil // comments only: a v2 file without tokens
	}
	if !strings.HasPrefix(first, "{") { // legacy
		tok := strings.TrimSpace(string(data))
		switch {
		case strings.ContainsAny(tok, "\r\n"):
			return nil, 0, errors.New("a legacy token file holds one line (a v2 file's first line starts with '{')")
		case len(tok) > MaxLegacyTokenLen:
			return nil, 0, fmt.Errorf("the token exceeds %d bytes", MaxLegacyTokenLen)
		case !validLegacyToken(tok):
			// Fail closed: this is most likely a damaged v2 file (a JSON
			// array, a quoted line), whose text must not become an admin
			// token.
			return nil, 0, errors.New("a legacy token is printable ASCII without spaces, quotes, braces or brackets; " +
				"is this a damaged v2 file? (one JSON object per line, the first line starting with '{')")
		}
		return []TokenSpec{{SHA256: sha256.Sum256([]byte(tok)), Role: RoleAdmin}}, len(tok), nil
	}
	var (
		specs []TokenSpec
		names = map[string]bool{}
		sums  = map[[sha256.Size]byte]bool{}
	)
	for i, line := range strings.Split(string(data), "\n") {
		n := i + 1
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		spec, err := parseTokenLine(line)
		if err != nil {
			return nil, 0, fmt.Errorf("line %d: %w", n, err)
		}
		switch {
		case names[spec.Name]:
			return nil, 0, fmt.Errorf("line %d: the name %q is used twice", n, spec.Name)
		case sums[spec.SHA256]:
			return nil, 0, fmt.Errorf("line %d: this sha256 is used twice", n)
		case len(specs) >= MaxTokens:
			return nil, 0, fmt.Errorf("line %d: more than %d tokens", n, MaxTokens)
		}
		names[spec.Name], sums[spec.SHA256] = true, true
		specs = append(specs, spec)
	}
	return specs, 0, nil
}

// parseTokenLine decodes and validates one v2 line. Errors never quote the
// line: it could hold a token pasted by mistake.
func parseTokenLine(line string) (TokenSpec, error) {
	if !strings.HasPrefix(line, "{") {
		return TokenSpec{}, errors.New("not a JSON object (a v2 token file holds one JSON object per line)")
	}
	dec := json.NewDecoder(strings.NewReader(line))
	dec.DisallowUnknownFields()
	var l tokenLine
	if err := dec.Decode(&l); err != nil {
		var syn *json.SyntaxError
		if errors.As(err, &syn) {
			return TokenSpec{}, fmt.Errorf("malformed JSON at byte %d", syn.Offset)
		}
		if strings.HasPrefix(err.Error(), "json: unknown field") {
			return TokenSpec{}, errors.New("unknown field (want name, sha256, role, zones, expires)")
		}
		return TokenSpec{}, errors.New("malformed JSON: name, sha256, role and expires are strings, zones a list of strings")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return TokenSpec{}, errors.New("unexpected data after the JSON object")
	}
	spec := TokenSpec{Name: l.Name, Role: l.Role}
	if l.Zones != nil {
		if err := json.Unmarshal(l.Zones, &spec.Zones); err != nil {
			return TokenSpec{}, errors.New("malformed JSON: name, sha256, role and expires are strings, zones a list of strings")
		}
	}
	if !validTokenName(l.Name) {
		return TokenSpec{}, fmt.Errorf("name: want 1-%d characters of a-z, 0-9, '.', '_' and '-'", MaxTokenNameLen)
	}
	if len(l.SHA256) != 2*sha256.Size || strings.ToLower(l.SHA256) != l.SHA256 {
		return TokenSpec{}, fmt.Errorf("token %q: sha256: want %d lowercase hex digits (the SHA-256 of the token, not the token)", l.Name, 2*sha256.Size)
	}
	if _, err := hex.Decode(spec.SHA256[:], []byte(l.SHA256)); err != nil {
		return TokenSpec{}, fmt.Errorf("token %q: sha256: want %d lowercase hex digits", l.Name, 2*sha256.Size)
	}
	if !l.Role.Valid() {
		return TokenSpec{}, fmt.Errorf("token %q: role: want viewer, editor, operator, approver or admin", l.Name)
	}
	if l.Zones != nil && len(spec.Zones) == 0 {
		return TokenSpec{}, fmt.Errorf("token %q: zones: the list is empty; leave zones out for a token not limited to zones (an empty selector never means all)", l.Name)
	}
	if err := checkTokenZones(l.Role, spec.Zones); err != nil {
		return TokenSpec{}, fmt.Errorf("token %q: %w", l.Name, err)
	}
	if l.Expires != "" {
		t, err := time.Parse(time.RFC3339, l.Expires)
		if err != nil {
			return TokenSpec{}, fmt.Errorf("token %q: expires: want an RFC 3339 time such as 2027-06-30T00:00:00Z", l.Name)
		}
		spec.Expires = t
	}
	return spec, nil
}

// checkTokenZones applies the zone rules of ParseTokenFile.
func checkTokenZones(role Role, zones []string) error {
	switch {
	case len(zones) > 0 && role != RoleViewer && role != RoleEditor:
		return errors.New("zones: only viewer and editor tokens are limited to zones")
	case role == RoleEditor && len(zones) == 0:
		return errors.New("zones: an editor token needs its zones (an empty selector never means all)")
	case len(zones) > MaxTokenZones:
		return fmt.Errorf("zones: at most %d", MaxTokenZones)
	}
	seen := make(map[string]bool, len(zones))
	for i, z := range zones {
		if !validTokenName(z) {
			return fmt.Errorf("zones[%d]: not a zone ID", i)
		}
		if seen[z] {
			return fmt.Errorf("zones[%d]: %q is listed twice", i, z)
		}
		seen[z] = true
	}
	return nil
}

// utf8BOM is the UTF-8 byte order mark.
const utf8BOM = "\xef\xbb\xbf"

// validLegacyToken reports whether tok can be a legacy token: printable
// ASCII without spaces, quotes, braces or brackets. That covers the tokens
// people make (hex, base64, base64url, platform token new) and refuses the
// text of a damaged v2 file.
func validLegacyToken(tok string) bool {
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		if c <= ' ' || c > '~' || strings.IndexByte(`"'{}[]`, c) >= 0 {
			return false
		}
	}
	return tok != ""
}

// validTokenName reports whether s is 1-64 characters of [a-z0-9._-].
func validTokenName(s string) bool {
	if s == "" || len(s) > MaxTokenNameLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !('a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// TokenStore holds the admin tokens of a set of token files, reloaded when
// a file changes (Run). Lookups are lock-free: a reload swaps the whole set
// atomically, and a failed reload keeps the previous set.
type TokenStore struct {
	files  []string
	reload time.Duration
	now    func() time.Time
	log    *slog.Logger

	cur   atomic.Pointer[tokenSet]
	audit atomic.Pointer[AuditLog] // set by New; nil: reloads are not audited

	mu     sync.Mutex // guards stats and warned
	stats  []fileStat // the files as last read (Run)
	warned map[string]time.Time
}

// tokenSet is one loaded set of tokens, every one named.
type tokenSet struct {
	specs []TokenSpec
}

// fileStat is what Run compares to notice a changed file.
type fileStat struct {
	mod  int64 // UnixNano
	size int64
	err  bool
}

// NewTokenStore reads the token files (legacy or v2, see ParseTokenFile)
// and returns their tokens. Names are unique across files and so are
// digests; together the files hold at most MaxTokens and at least one
// token. reload is how often Run polls the files' modification times and
// sizes (0 or negative: Run returns at once). now is the clock of expiry
// checks (default time.Now); log defaults to slog.Default().
func NewTokenStore(files []string, reload time.Duration, now func() time.Time, log *slog.Logger) (*TokenStore, error) {
	if len(files) == 0 {
		return nil, errors.New("api: no admin token file")
	}
	if now == nil {
		now = time.Now
	}
	if log == nil {
		log = slog.Default()
	}
	s := &TokenStore{
		files:  slices.Clone(files),
		reload: reload,
		now:    now,
		log:    log.With("component", "api-tokens"),
		warned: map[string]time.Time{},
	}
	s.stats = s.statFiles()
	set, _, err := s.load(false)
	if err != nil {
		return nil, err
	}
	if len(set.specs) == 0 {
		return nil, fmt.Errorf("api: the admin token files hold no token: %s", strings.Join(files, ", "))
	}
	s.cur.Store(set)
	s.warnExpiring(set)
	return s, nil
}

// Len returns the number of tokens currently loaded.
func (s *TokenStore) Len() int { return len(s.cur.Load().specs) }

// Lookup returns the token whose SHA-256 matches token's. Every token is
// compared, in constant time, so timing reveals neither the token nor which
// one matched. Expiry is not checked (see Expired).
func (s *TokenStore) Lookup(token string) (TokenSpec, bool) {
	return s.lookupSum(sha256.Sum256([]byte(token)))
}

func (s *TokenStore) lookupSum(sum [sha256.Size]byte) (TokenSpec, bool) {
	set := s.cur.Load()
	match := -1
	for i := range set.specs {
		if subtle.ConstantTimeCompare(sum[:], set.specs[i].SHA256[:]) == 1 && match < 0 {
			match = i
		}
	}
	if match < 0 {
		return TokenSpec{}, false
	}
	spec := set.specs[match]
	spec.Zones = slices.Clone(spec.Zones)
	return spec, true
}

// Expired reports whether spec has expired by the store's clock.
func (s *TokenStore) Expired(spec TokenSpec) bool {
	return !spec.Expires.IsZero() && !s.now().Before(spec.Expires)
}

// Run polls the token files every reload interval until ctx ends. When a
// file's modification time or size changed (or it became unreadable, or
// readable again) every file is read again: on success the new set
// replaces the old one at once, on any error the previous set is kept and
// the error is logged. A file that no longer exists holds no token: deleting
// a file revokes its tokens at the next poll (logged at warning; at start a
// missing file is an error). Both outcomes are written to the audit log
// (token_reload with the number of tokens per role; token_reload_failed with
// the error). With reload 0 or negative Run returns at once.
func (s *TokenStore) Run(ctx context.Context) {
	if s.reload <= 0 {
		return
	}
	t := time.NewTicker(s.reload)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.poll()
		}
	}
}

// poll is one round of Run: reload when a file changed; warn about tokens
// that expire soon.
func (s *TokenStore) poll() {
	defer func() {
		if v := recover(); v != nil {
			s.reloadFailed(fmt.Errorf("api: token reload panicked: %v", v))
		}
	}()
	stats := s.statFiles()
	s.mu.Lock()
	changed := !slices.Equal(stats, s.stats)
	s.stats = stats
	s.mu.Unlock()
	if !changed {
		s.warnExpiring(s.cur.Load())
		return
	}
	set, gone, err := s.load(true)
	if err != nil {
		s.reloadFailed(err)
		return
	}
	s.cur.Store(set)
	for _, p := range gone {
		s.log.Warn("admin token file is gone: its tokens are revoked", "file", p)
	}
	counts := set.counts()
	if len(set.specs) == 0 {
		s.log.Warn("admin tokens reloaded: the token files hold no token; only tokens given in code still work")
	}
	s.log.Info("admin tokens reloaded", "tokens", len(set.specs), "per_role", fmt.Sprint(counts))
	if a := s.audit.Load(); a != nil {
		if err := a.write(AuditEntry{Kind: AuditTokenReload, Counts: counts}); err != nil {
			s.log.Error("audit log: the token reload could not be recorded", "err", err)
		}
	}
	s.mu.Lock()
	for name := range s.warned {
		if !set.has(name) {
			delete(s.warned, name)
		}
	}
	s.mu.Unlock()
	s.warnExpiring(set)
}

// reloadFailed logs and audits a failed reload; the previous set stays.
func (s *TokenStore) reloadFailed(err error) {
	s.log.Error("admin token reload failed; the previous tokens stay in use", "err", err)
	if a := s.audit.Load(); a != nil {
		if aerr := a.write(AuditEntry{Kind: AuditTokenReloadFailed, Reason: err.Error()}); aerr != nil {
			s.log.Error("audit log: the failed token reload could not be recorded", "err", aerr)
		}
	}
}

// statFiles returns the modification time and size of every file.
func (s *TokenStore) statFiles() []fileStat {
	out := make([]fileStat, len(s.files))
	for i, p := range s.files {
		fi, err := os.Stat(p)
		if err != nil {
			out[i] = fileStat{err: true}
			continue
		}
		out[i] = fileStat{mod: fi.ModTime().UnixNano(), size: fi.Size()}
	}
	return out
}

// load reads and parses every file. Legacy tokens are named
// "token:<file index>". With reload, a file that does not exist holds no
// token (it was deleted: its tokens are revoked) and is returned in gone;
// otherwise (at start) it is an error.
func (s *TokenStore) load(reload bool) (*tokenSet, []string, error) {
	set := &tokenSet{}
	var gone []string
	names := map[string]string{}
	sums := map[[sha256.Size]byte]string{}
	for i, path := range s.files {
		data, err := readTokenFile(path)
		if reload && errors.Is(err, fs.ErrNotExist) {
			gone = append(gone, path)
			continue
		}
		if err != nil {
			return nil, nil, fmt.Errorf("api: admin token file %s: %w", path, err)
		}
		specs, legacyLen, err := parseTokenFile(data)
		if err != nil {
			return nil, nil, fmt.Errorf("api: admin token file %s: %w", path, err)
		}
		if legacyLen > 0 && legacyLen < minLegacyTokenLen {
			s.log.Warn("admin token is short: use at least 32 random characters (platform token new)", "file", path, "length", legacyLen)
		}
		for _, sp := range specs {
			if sp.Name == "" {
				sp.Name = "token:" + strconv.Itoa(i)
			}
			if other, ok := names[sp.Name]; ok {
				return nil, nil, fmt.Errorf("api: admin token file %s: the name %q is also used in %s", path, sp.Name, other)
			}
			if other, ok := sums[sp.SHA256]; ok {
				return nil, nil, fmt.Errorf("api: admin token file %s: token %q has the same sha256 as a token in %s", path, sp.Name, other)
			}
			if len(set.specs) >= MaxTokens {
				return nil, nil, fmt.Errorf("api: the admin token files hold more than %d tokens", MaxTokens)
			}
			names[sp.Name], sums[sp.SHA256] = path, path
			set.specs = append(set.specs, sp)
		}
	}
	return set, gone, nil
}

// readTokenFile reads a regular file of at most MaxTokenFileBytes.
func readTokenFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	var b bytes.Buffer
	if _, err := b.ReadFrom(io.LimitReader(f, MaxTokenFileBytes+1)); err != nil {
		return nil, err
	}
	if b.Len() > MaxTokenFileBytes {
		return nil, fmt.Errorf("the file exceeds %d bytes", MaxTokenFileBytes)
	}
	return b.Bytes(), nil
}

// warnExpiring logs a warning for every token of set that expires within
// expiryWarning, at most once per expiryWarnEvery per name.
func (s *TokenStore) warnExpiring(set *tokenSet) {
	now := s.now()
	for i := range set.specs {
		s.noteUse(set.specs[i], now)
	}
}

// noteUse logs a warning when spec expires within expiryWarning, at most
// once per expiryWarnEvery per name.
func (s *TokenStore) noteUse(spec TokenSpec, now time.Time) {
	if spec.Expires.IsZero() || spec.Expires.Sub(now) > expiryWarning {
		return
	}
	s.mu.Lock()
	last, ok := s.warned[spec.Name]
	due := !ok || now.Sub(last) >= expiryWarnEvery
	if due {
		s.warned[spec.Name] = now
	}
	s.mu.Unlock()
	if !due {
		return
	}
	if now.Before(spec.Expires) {
		s.log.Warn("admin token expires soon; issue a new one (platform token new)", "name", spec.Name, "role", spec.Role,
			"expires", spec.Expires.UTC().Format(time.RFC3339), "in", spec.Expires.Sub(now).Round(time.Minute))
	} else {
		s.log.Warn("admin token has expired; remove it from its file", "name", spec.Name, "expired", spec.Expires.UTC().Format(time.RFC3339))
	}
}

// counts returns the number of tokens per role.
func (t *tokenSet) counts() map[string]int {
	out := map[string]int{}
	for _, sp := range t.specs {
		out[string(sp.Role)]++
	}
	return out
}

// has reports whether a token of the set is named name.
func (t *tokenSet) has(name string) bool {
	for _, sp := range t.specs {
		if sp.Name == name {
			return true
		}
	}
	return false
}
