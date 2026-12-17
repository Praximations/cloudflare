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
//     The file holds only the SHA-256 of each token, never the token.
//
// A file with no such line (empty, blank or comments only) holds no token:
// removing a legacy file's token, or a v2 file's last line, revokes it.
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
// A file holds at most MaxTokenFileBytes and MaxTokens tokens. A file
// without a token line (empty, blank or comments only) holds no token: it
// is not an error.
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
	first := "" // the first line that is neither blank nor a comment
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") {
			first = line
			break
		}
	}
	if first == "" {
		// Empty, blank or comments only: no token. Removing the last token
		// of a file (a legacy file's only line, a v2 file's last line)
		// leaves it so, and that revocation must apply. A file caught
		// empty in the middle of a rewrite fails closed until the next
		// poll reads its new content.
		return nil, 0, nil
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

// TokenStore holds the admin tokens of a set of token files (Run reloads
// them). Lookups are lock-free: a reload swaps the whole set atomically.
//
// Each file is loaded on its own. A file that reads and parses replaces its
// tokens (an empty or blank file holds none, as one of comments only); a
// deleted file holds none (its tokens are revoked); a file that cannot be
// read or parsed (or is not a regular file) keeps exactly the tokens it had
// in use (fail static), is read again at every poll until it loads or is
// deleted, and is reported: ERROR when it starts failing (or fails
// differently), INFO when it loads again, a token_reload_failed audit
// entry, and an admin_tokens_stale line in GET /api/v1/config/status
// (warnings). So one damaged file never holds back another file's changes,
// revocations included.
//
// Names and digests are unique across the files. At start a name or
// digest in two files is an error. At a reload a token is refused (left
// out, so it gets 401) when another file holds its name or digest, unless
// it held that name or digest in the set in use: a token in use keeps
// working, a newcomer that clashes with it is refused until the clash is
// gone, and when no token in use holds the name or digest every token of
// the clash is refused. Nothing is ever granted on a name or digest that
// two files claim (admin_tokens_conflict, logged at ERROR and audited). A
// file that fails, or is held back by the limit below, still claims every
// name and digest it listed when it last loaded (fileState.claims): its
// damage never ends a clash, so it never grants another file's token.
//
// The files hold at most MaxTokens tokens together. A reload that would
// take them past it applies, for each file that loaded, only the tokens it
// had in use and still lists: what it removed is revoked, what it added
// waits (the file is reported stale) until the total allows it.
//
// Zero tokens is a state, at start as after a reload: files that are
// present and parse but hold no token (empty, blank or only comments) are
// accepted, with a WARN and admin_tokens_empty in the status; every API
// call presenting a token of the files then gets 401. At start a missing,
// unreadable or malformed file, a name or digest in two files and more
// than MaxTokens tokens are errors (there are no previous tokens to keep).
type TokenStore struct {
	files  []string
	reload time.Duration
	now    func() time.Time
	log    *slog.Logger

	cur   atomic.Pointer[tokenSet]
	audit atomic.Pointer[AuditLog] // set by New; nil: reloads are not audited

	reloadMu sync.Mutex  // serializes reloads (poll); guards state
	state    []fileState // per file, in files order

	mu     sync.Mutex // guards warned
	warned map[string]time.Time
}

// fileState is what the store holds of one token file.
type fileState struct {
	stat fileStat // as last read
	// specs are the tokens the file offers: those of its last load, or,
	// while it fails (err), the tokens it had in use when it started
	// failing, or, while the limit holds it back, the tokens it had in use
	// and still lists.
	specs []TokenSpec
	// claims are the tokens the file lists but does not offer: while it
	// fails, those of its last load that were not in use (refused for a
	// clash, or held back by the limit); while the limit holds it back,
	// the tokens it adds. They are never granted, but their names and
	// digests clash with other files' tokens (build) as if the file had
	// loaded: so a file's damage never grants another file's token.
	claims []TokenSpec
	err    string    // why it cannot be loaded (never its content); "": it loaded
	since  time.Time // when it started failing with err
	gone   bool      // it did not exist at the last read: it holds no token
}

// tokenSet is one loaded set of tokens, every one named.
type tokenSet struct {
	specs []TokenSpec
	file  []int // file[i] is the index of the file specs[i] comes from
	// refused are the tokens left out because another file holds their
	// name or digest.
	refused []refusal
	// warnings are the store's lines for GET /api/v1/config/status.
	warnings []string
}

// refusal is a token left out of a set because another file holds its
// name or digest.
type refusal struct {
	file, other int    // the token's file, and a file holding its name or digest
	name, what  string // the token's name; "name" or "sha256"
}

// fileStat is what Run compares to notice a changed file.
type fileStat struct {
	mod  int64 // UnixNano
	size int64
	err  bool
}

// Status line markers (GET /api/v1/config/status warnings).
const (
	// WarnTokensStale marks a token file that cannot be loaded and keeps
	// the tokens it had in use.
	WarnTokensStale = "admin_tokens_stale"
	// WarnTokensConflict marks tokens refused because another file holds
	// their name or digest.
	WarnTokensConflict = "admin_tokens_conflict"
	// WarnTokensEmpty marks token files without a token in use.
	WarnTokensEmpty = "admin_tokens_empty"

	// maxRefusedLines bounds the admin_tokens_conflict status lines.
	maxRefusedLines = 10
)

// NewTokenStore reads the token files (legacy or v2, see ParseTokenFile)
// and returns their tokens. Names are unique across files and so are
// digests; together the files hold at most MaxTokens tokens, and possibly
// none (logged at WARN: admin_tokens_empty; an empty, blank or comments-only
// file holds none). A missing, unreadable, malformed or non-regular file is
// an error. reload is how often Run polls the files'
// modification times and sizes (0 or negative: Run returns at once). now
// is the clock of expiry checks (default time.Now); log defaults to
// slog.Default().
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
		state:  make([]fileState, len(files)),
		warned: map[string]time.Time{},
	}
	names := map[string]string{}
	sums := map[[sha256.Size]byte]string{}
	total := 0
	for i, path := range s.files {
		st := statToken(path) // before the read: a change during it is seen at the next poll
		specs, err := s.loadFile(i)
		if err != nil {
			return nil, fmt.Errorf("api: admin token file %s: %w", path, err)
		}
		for _, sp := range specs {
			if other, ok := names[sp.Name]; ok {
				return nil, fmt.Errorf("api: admin token file %s: the name %q is also used in %s", path, sp.Name, other)
			}
			if other, ok := sums[sp.SHA256]; ok {
				return nil, fmt.Errorf("api: admin token file %s: token %q has the same sha256 as a token in %s", path, sp.Name, other)
			}
			names[sp.Name], sums[sp.SHA256] = path, path
		}
		if total += len(specs); total > MaxTokens {
			return nil, fmt.Errorf("api: the admin token files hold more than %d tokens", MaxTokens)
		}
		s.state[i] = fileState{stat: st, specs: specs}
	}
	set := s.build(s.state, nil)
	s.cur.Store(set)
	if len(set.specs) == 0 {
		s.log.Warn("the admin token files hold no token: every API call with a token from them gets 401 until a file holds one ("+WarnTokensEmpty+")",
			"files", strings.Join(s.files, ", "))
	}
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

// warnings returns the store's lines for the warnings of GET
// /api/v1/config/status: one per file that cannot be loaded
// (admin_tokens_stale), the tokens refused because another file holds
// their name or digest (admin_tokens_conflict, at most maxRefusedLines and
// a line counting the rest), and one while no token of the files is in use
// (admin_tokens_empty).
func (s *TokenStore) warnings() []string { return slices.Clone(s.cur.Load().warnings) }

// Run polls the token files every reload interval until ctx ends (see
// TokenStore for what a reload does). A file is read again when its
// modification time or size changed, when it became unreadable or
// readable again, and at every poll while it cannot be loaded. With reload
// 0 or negative Run returns at once.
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

// poll is one round of Run: read the files that changed and those that
// failed, apply what loaded, report what changed; warn about tokens that
// expire soon.
func (s *TokenStore) poll() {
	s.reloadMu.Lock()
	defer s.reloadMu.Unlock()
	defer func() {
		if v := recover(); v != nil {
			s.reloadFailed(fmt.Errorf("api: token reload panicked: %v", v))
		}
	}()
	prev := s.cur.Load()
	now := s.now()
	next := slices.Clone(s.state)
	loaded := make([]bool, len(s.files)) // read, parsed and applied in full this round
	for i, path := range s.files {
		st, old := statToken(path), s.state[i]
		if st == old.stat && old.err == "" {
			continue // unchanged (a failing file is read again at every poll)
		}
		specs, err := s.loadFile(i)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			next[i] = fileState{stat: st, gone: true}
		case err != nil:
			n := fileState{stat: st, specs: old.specs, claims: old.claims, err: err.Error(), since: old.since}
			if old.err == "" {
				// Starts failing: it keeps what it has in use, and the rest
				// of its last load (tokens refused for a clash) still
				// claims its names and digests, so the clash outlives the
				// damage.
				n.specs, n.since = prev.of(i), now
				n.claims = subtractSpecs(old.specs, n.specs)
			}
			next[i] = n
		default:
			next[i], loaded[i] = fileState{stat: st, specs: specs}, true
		}
	}
	if countSpecs(next) > MaxTokens {
		// Each file that loaded keeps only the tokens it had in use and
		// still lists: removals apply, additions wait. That takes the
		// total back under the previous one, which was within the bound.
		limit := fmt.Sprintf("the admin token files would hold more than %d tokens: the tokens this file adds wait until the total allows them (those it removed are revoked)", MaxTokens)
		for i := range next {
			if !loaded[i] {
				continue
			}
			kept := intersectSpecs(prev.of(i), next[i].specs)
			if len(kept) == len(next[i].specs) {
				continue // it adds nothing
			}
			// What it adds waits, but still claims its names and digests.
			n := fileState{stat: next[i].stat, specs: kept, claims: subtractSpecs(next[i].specs, kept), err: limit, since: now}
			if old := s.state[i]; old.err != "" {
				n.since = old.since
			}
			next[i], loaded[i] = n, false
		}
	}
	changed := slices.Contains(loaded, true)
	for i := range next {
		if !sameFileState(s.state[i], next[i]) {
			changed = true
		}
	}
	if !changed {
		s.state = next
		s.warnExpiring(prev)
		return
	}
	old := s.state
	set := s.build(next, prev)
	s.state = next
	s.cur.Store(set)
	s.report(old, next, prev, set, loaded, now)
}

// report logs and audits what a reload changed: files gone, failing,
// loading again, tokens refused, and the new set.
func (s *TokenStore) report(old, next []fileState, prev, set *tokenSet, loaded []bool, now time.Time) {
	reloaded := slices.Contains(loaded, true) || !sameSpecs(prev.specs, set.specs)
	for i, path := range s.files {
		o, n := old[i], next[i]
		switch {
		case n.gone && !o.gone:
			reloaded = true
			s.log.Warn("admin token file is gone: its tokens are revoked", "file", path)
		case n.err != "" && n.err != o.err:
			s.log.Error("admin token file cannot be loaded: it keeps the tokens it had in use and is read again at every poll ("+WarnTokensStale+")",
				"file", path, "err", n.err, "tokens_kept", len(n.specs))
			s.auditWrite(AuditEntry{Kind: AuditTokenReloadFailed, Reason: "api: admin token file " + path + ": " + n.err})
		case n.err == "" && o.err != "" && !n.gone:
			s.log.Info("admin token file loads again ("+WarnTokensStale+" cleared)", "file", path, "tokens", len(n.specs),
				"failed_for", now.Sub(o.since).Round(time.Second))
		}
		if loaded[i] && len(n.specs) == 0 {
			if inUse := len(prev.of(i)); inUse > 0 {
				s.log.Warn("admin token file holds no token: its tokens are revoked", "file", path, "revoked", inUse)
			}
		}
	}
	if !sameRefusals(prev.refused, set.refused) {
		if len(set.refused) > 0 {
			desc := s.describeRefused(set.refused)
			s.log.Error("admin tokens refused: another token file holds their name or sha256; they get 401 until only one file does ("+WarnTokensConflict+")",
				"refused", desc)
			s.auditWrite(AuditEntry{Kind: AuditTokenReloadFailed, Reason: "api: admin tokens refused, another token file holds their name or sha256: " + desc})
		} else {
			s.log.Info("admin token conflict resolved: no token is refused (" + WarnTokensConflict + " cleared)")
		}
	}
	if reloaded {
		counts := set.counts()
		s.log.Info("admin tokens reloaded", "tokens", len(set.specs), "per_role", fmt.Sprint(counts),
			"stale_files", countStale(next), "refused", len(set.refused))
		if len(set.specs) == 0 {
			s.log.Warn("admin tokens reloaded: the token files hold no token in use; every API call with a token from them gets 401 until a file holds one ("+WarnTokensEmpty+")",
				"files", strings.Join(s.files, ", "))
		}
		s.auditWrite(AuditEntry{Kind: AuditTokenReload, Counts: counts})
		s.mu.Lock()
		for name := range s.warned {
			if !set.has(name) {
				delete(s.warned, name)
			}
		}
		s.mu.Unlock()
	}
	s.warnExpiring(set)
}

// auditWrite writes a reload's entry to the audit log, if there is one.
func (s *TokenStore) auditWrite(e AuditEntry) {
	a := s.audit.Load()
	if a == nil {
		return
	}
	if err := a.write(e); err != nil {
		s.log.Error("audit log: a token reload could not be recorded", "err", err, "kind", e.Kind)
	}
}

// reloadFailed logs and audits a reload that panicked; the set in use
// stays.
func (s *TokenStore) reloadFailed(err error) {
	s.log.Error("admin token reload failed; the previous tokens stay in use", "err", err)
	if a := s.audit.Load(); a != nil {
		if aerr := a.write(AuditEntry{Kind: AuditTokenReloadFailed, Reason: err.Error()}); aerr != nil {
			s.log.Error("audit log: the failed token reload could not be recorded", "err", aerr)
		}
	}
}

// statToken returns the modification time and size of a file.
func statToken(path string) fileStat {
	fi, err := os.Stat(path)
	if err != nil {
		return fileStat{err: true}
	}
	return fileStat{mod: fi.ModTime().UnixNano(), size: fi.Size()}
}

// loadFile reads and parses file i; a legacy token is named "token:<i>".
// The error names neither the file (callers do) nor its content.
func (s *TokenStore) loadFile(i int) ([]TokenSpec, error) {
	path := s.files[i]
	data, err := readTokenFile(path)
	if err != nil {
		return nil, err
	}
	specs, legacyLen, err := parseTokenFile(data)
	if err != nil {
		return nil, err
	}
	if legacyLen > 0 && legacyLen < minLegacyTokenLen {
		s.log.Warn("admin token is short: use at least 32 random characters (platform token new)", "file", path, "length", legacyLen)
	}
	for j := range specs {
		if specs[j].Name == "" {
			specs[j].Name = "token:" + strconv.Itoa(i)
		}
	}
	return specs, nil
}

// build makes the set of state, the files' tokens in file order. A token
// whose name or digest another file also holds or claims is refused unless
// its file held that name (or digest) in prev, the set in use (nil at
// start, where clashes are errors before build). A file's claims clash as
// its tokens do but are never granted; a claim that clashes is listed as
// refused. Its warnings describe state and the refusals.
func (s *TokenStore) build(state []fileState, prev *tokenSet) *tokenSet {
	type cand struct {
		file  int
		spec  TokenSpec
		claim bool // listed but not offered (fileState.claims): never granted
	}
	var cands []cand
	byName := map[string][]int{}
	bySum := map[[sha256.Size]byte][]int{}
	add := func(c cand) {
		byName[c.spec.Name] = append(byName[c.spec.Name], len(cands))
		bySum[c.spec.SHA256] = append(bySum[c.spec.SHA256], len(cands))
		cands = append(cands, c)
	}
	for i := range state {
		for _, sp := range state[i].specs {
			add(cand{file: i, spec: sp})
		}
		for _, sp := range state[i].claims {
			add(cand{file: i, spec: sp, claim: true})
		}
	}
	heldName, heldSum := map[string]int{}, map[[sha256.Size]byte]int{}
	if prev != nil {
		for j, sp := range prev.specs {
			heldName[sp.Name], heldSum[sp.SHA256] = prev.file[j], prev.file[j]
		}
	}
	// clash returns, when the token of cands[k] must be refused over group
	// (the candidates sharing its name or digest), a file of the clash
	// (the holder, if one is in it); -1 when it is kept.
	clash := func(k int, group []int, holder int, held bool) int {
		if len(group) < 2 {
			return -1
		}
		other := -1
		for _, g := range group {
			f := cands[g].file
			switch {
			case f == cands[k].file:
			case held && f == holder:
				return f
			case other < 0:
				other = f
			}
		}
		if held && cands[k].file == holder {
			return -1 // in use: it keeps its name and digest
		}
		return other
	}
	set := &tokenSet{}
	for k, c := range cands {
		h, held := heldName[c.spec.Name]
		other, what := clash(k, byName[c.spec.Name], h, held), "name"
		if other < 0 {
			h, held = heldSum[c.spec.SHA256]
			other, what = clash(k, bySum[c.spec.SHA256], h, held), "sha256"
		}
		if other >= 0 {
			set.refused = append(set.refused, refusal{file: c.file, other: other, name: c.spec.Name, what: what})
			continue
		}
		if c.claim {
			continue // waits for its file to load (and the limit)
		}
		set.specs = append(set.specs, c.spec)
		set.file = append(set.file, c.file)
	}
	for i := range state {
		if st := state[i]; st.err != "" {
			set.warnings = append(set.warnings, fmt.Sprintf("admin token file %s cannot be loaded since %s: %s; %d of its tokens stay in use until it loads (%s)",
				s.files[i], st.since.UTC().Format(time.RFC3339), st.err, len(set.of(i)), WarnTokensStale))
		}
	}
	for j, r := range set.refused {
		if j == maxRefusedLines {
			set.warnings = append(set.warnings, fmt.Sprintf("... and %d more admin tokens refused (%s)", len(set.refused)-j, WarnTokensConflict))
			break
		}
		set.warnings = append(set.warnings, fmt.Sprintf("admin token %q of %s is refused: its %s is also held by %s (%s)",
			r.name, s.files[r.file], r.what, s.files[r.other], WarnTokensConflict))
	}
	if len(set.specs) == 0 {
		set.warnings = append(set.warnings, "the admin token files hold no token in use: every API call with a token from them gets 401 ("+WarnTokensEmpty+")")
	}
	return set
}

// describeRefused is refused as one line for the log and the audit log:
// names and files, never a digest.
func (s *TokenStore) describeRefused(refused []refusal) string {
	parts := make([]string, 0, min(len(refused), maxRefusedLines)+1)
	for j, r := range refused {
		if j == maxRefusedLines {
			parts = append(parts, fmt.Sprintf("and %d more", len(refused)-j))
			break
		}
		parts = append(parts, fmt.Sprintf("%s in %s (its %s is also in %s)", r.name, s.files[r.file], r.what, s.files[r.other]))
	}
	return strings.Join(parts, "; ")
}

// errNotRegular refuses a token path that is not a regular file.
var errNotRegular = errors.New("not a regular file")

// afterTokenStat, if set (tests), runs between readTokenFile's Stat and
// its open, where a FIFO can be swapped in.
var afterTokenStat atomic.Pointer[func(path string)]

// readTokenFile reads a regular file of at most MaxTokenFileBytes. Anything
// else is refused before it is opened: opening a FIFO for reading blocks
// until a writer comes, which would stall the start, or a poll and every
// later one (reloadMu), so that no file's revocation would apply. A file
// replaced after that check is caught by openTokenFile, which does not
// block on a FIFO (O_NONBLOCK on unix) and checks the open file again.
func readTokenFile(path string) ([]byte, error) {
	if fi, err := os.Stat(path); err != nil {
		return nil, err
	} else if !fi.Mode().IsRegular() {
		return nil, errNotRegular
	}
	if hook := afterTokenStat.Load(); hook != nil {
		(*hook)(path)
	}
	f, err := openTokenFile(path) // tokens_open_*.go
	if err != nil {
		return nil, err
	}
	defer f.Close()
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

// of returns the tokens of the set that come from file i.
func (t *tokenSet) of(i int) []TokenSpec {
	var out []TokenSpec
	for j, sp := range t.specs {
		if t.file[j] == i {
			out = append(out, sp)
		}
	}
	return out
}

// countSpecs returns the number of tokens the files offer together.
func countSpecs(state []fileState) int {
	n := 0
	for i := range state {
		n += len(state[i].specs)
	}
	return n
}

// countStale returns the number of files that cannot be loaded.
func countStale(state []fileState) int {
	n := 0
	for i := range state {
		if state[i].err != "" {
			n++
		}
	}
	return n
}

// intersectSpecs returns the tokens of next that prev holds as they are
// (same name, digest, role, zones and expiry), in next's order.
func intersectSpecs(prev, next []TokenSpec) []TokenSpec {
	bySum := make(map[[sha256.Size]byte]TokenSpec, len(prev))
	for _, p := range prev {
		bySum[p.SHA256] = p
	}
	var out []TokenSpec
	for _, n := range next {
		if p, ok := bySum[n.SHA256]; ok && sameSpec(p, n) {
			out = append(out, n)
		}
	}
	return out
}

// sameSpec reports whether a and b are the same token in every field.
func sameSpec(a, b TokenSpec) bool {
	return a.Name == b.Name && a.SHA256 == b.SHA256 && a.Role == b.Role && slices.Equal(a.Zones, b.Zones) && a.Expires.Equal(b.Expires)
}

// sameSpecs reports whether a and b hold the same tokens in the same order.
func sameSpecs(a, b []TokenSpec) bool {
	return slices.EqualFunc(a, b, sameSpec)
}

// sameFileState reports whether a reload leaves a file's state as it was
// (its stat aside).
func sameFileState(a, b fileState) bool {
	return a.err == b.err && a.gone == b.gone && sameSpecs(a.specs, b.specs) && sameSpecs(a.claims, b.claims)
}

// subtractSpecs returns the tokens of all that offered does not hold as
// they are (same name, digest, role, zones and expiry), in all's order.
func subtractSpecs(all, offered []TokenSpec) []TokenSpec {
	bySum := make(map[[sha256.Size]byte]TokenSpec, len(offered))
	for _, o := range offered {
		bySum[o.SHA256] = o
	}
	var out []TokenSpec
	for _, a := range all {
		if o, ok := bySum[a.SHA256]; !ok || !sameSpec(o, a) {
			out = append(out, a)
		}
	}
	return out
}

// sameRefusals reports whether a and b refuse the same tokens.
func sameRefusals(a, b []refusal) bool {
	return slices.Equal(a, b)
}
