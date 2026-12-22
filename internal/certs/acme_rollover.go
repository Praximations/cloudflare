package certs

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/acme"
)

// ACME account key rollover (RFC 8555 section 7.3.5), crash safe.
//
// RolloverAccountKey generates a key of the current key's type and writes
// it to AccountKeyFile+".pending" (0600, never over an existing file,
// synced with its directory) before it asks the CA to change the account's
// key in a single request. If the CA answers yes, the pending file is
// renamed over the key file and issuances switch to the new key. If it
// refuses (a 4xx problem other than 409, 429 or a bad nonce), nothing
// changed and the pending file is removed. Any other outcome (a transport
// error, a timeout, a 5xx) is ambiguous: the CA may still apply the change.
// The pending key is then kept and resolved by asking the CA which key it
// knows (newAccount with onlyReturnExisting):
//
//	the CA knows the pending key   it becomes the account key at once
//	it knows the current key only  the pending key is removed, but only by
//	                               a check made at least the confirm delay
//	                               after the key change was abandoned (a
//	                               change still in flight could apply later)
//	it knows neither               the same; the current key is then
//	                               registered again (a CA reset)
//	a check fails                  unresolved: retried; the alarm shows it
//
// A pending file found at construction (a crash during a rollover) is
// resolved the same way. Until the outcome is known, no account is
// registered: that could create a second account under the key the CA
// replaced. Issuance goes on with the current key once the CA confirmed
// it still knows it.

const (
	// pendingSuffix names the pending key file next to the key file.
	pendingSuffix = ".pending"
	// pendingConfirmDelay: a pending key is given up only by a check at
	// least this long after its key change could last have been in
	// flight.
	pendingConfirmDelay = 5 * time.Minute
	// pendingResolveEvery bounds how often issuances check a pending key
	// with the CA.
	pendingResolveEvery = time.Minute
	// probeTimeout bounds one resolution's checks with the CA when the
	// caller's context cannot be used.
	probeTimeout = 2 * time.Minute
	// maxKeyChangeAttempts bounds the key change requests of one rollover:
	// only a bad nonce, which the CA refuses before processing, is retried.
	maxKeyChangeAttempts = 3
	// maxPendingFileSize bounds the pending key file read at construction.
	maxPendingFileSize = 64 << 10
)

// Errors of RolloverAccountKey and ResolvePendingAccountKey. They may be
// wrapped; test with errors.Is.
var (
	ErrRolloverBusy        = errors.New("certs: an ACME account key rollover is already running")
	ErrRolloverUnavailable = errors.New("certs: ACME account key rollover is unavailable")
	ErrRolloverUnresolved  = errors.New("certs: the outcome of an ACME account key rollover is not known yet")
)

// RolloverRefusedError: the CA refused the key change, or the account
// lookup before it failed; nothing changed.
type RolloverRefusedError struct{ Err error }

func (e *RolloverRefusedError) Error() string {
	return "certs: the ACME CA refused the account key rollover; nothing changed: " + e.Err.Error()
}

func (e *RolloverRefusedError) Unwrap() error { return e.Err }

// KeyChangedError: the caller expected another current key (a retried
// request whose first attempt already rolled the key over).
type KeyChangedError struct {
	// Current is the RFC 7638 thumbprint of the current account key.
	Current string
}

func (e *KeyChangedError) Error() string {
	return "certs: the ACME account key is not the expected one; its thumbprint is " + e.Current
}

// AccountRollover is the outcome of a successful rollover. It holds public
// facts only.
type AccountRollover struct {
	AccountURL string
	// KeyType is "ecdsa-p256", "ecdsa-p384", "ecdsa-p521" or "rsa-<bits>".
	KeyType string
	// KeyThumbprint and PreviousKeyThumbprint are RFC 7638 JWK thumbprints
	// (base64url) of the new and the replaced public key.
	KeyThumbprint         string
	PreviousKeyThumbprint string
	At                    time.Time
	Warnings              []string
}

// AccountStatus describes the ACME account. It holds public facts only.
type AccountStatus struct {
	// AccountURL is the account's URL at the CA, "" until known.
	AccountURL    string
	KeyType       string
	KeyThumbprint string
	// KeyFile is ACMEOptions.AccountKeyFile ("" disables rollover).
	KeyFile string
	// Pending: a rollover's outcome is not known yet; the pending key is
	// kept in PendingFile and no account is registered.
	Pending bool
	// PendingFile is the pending key's path ("" unless Pending).
	PendingFile string
	// UnresolvedSince and Unresolved say since when and why (zero and ""
	// while a rollover's own request runs). Unresolved names no directory
	// and no credential of a URL: callers with any role may see it.
	UnresolvedSince time.Time
	Unresolved      string
	// LastRollover is this process's last completed rollover, or nil.
	LastRollover *LastAccountRollover
}

// LastAccountRollover is a completed rollover.
type LastAccountRollover struct {
	At                    time.Time
	PreviousKeyThumbprint string
}

// pendingKey is a new account key whose rollover outcome is not known.
type pendingKey struct {
	key crypto.Signer // nil: the file cannot be used (broken)
	// since is when its key change could last have been in flight (zero
	// while this process's own request runs).
	since time.Time
	// broken says why the file cannot be used ("" when it can); such a
	// key is never removed automatically.
	broken string
}

// accountState is the issuer's status, guarded by ACMEIssuer.mu.
type accountState struct {
	accountURL      string
	pending         bool
	unresolvedSince time.Time
	unresolved      string
	lastRollover    *LastAccountRollover
}

func (a *ACMEIssuer) pendingPath() string { return a.keyFile + pendingSuffix }

// pendingName is the pending file's name without its directory, for
// messages that callers who may not see file paths read.
func (a *ACMEIssuer) pendingName() string { return filepath.Base(a.pendingPath()) }

// setAccountURL records the account URL for AccountStatus.
func (a *ACMEIssuer) setAccountURL(u string) {
	if u == "" {
		return
	}
	a.mu.Lock()
	a.status.accountURL = u
	a.mu.Unlock()
}

func (a *ACMEIssuer) accountURL() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.status.accountURL
}

// setPending records the pending state for AccountStatus and
// AccountWarnings: reason "" clears it. Both are shown to callers who may
// not see file paths, so the pending file goes by its base name in reason.
func (a *ACMEIssuer) setPending(pending bool, reason string) {
	reason = strings.ReplaceAll(reason, a.pendingPath(), a.pendingName())
	a.mu.Lock()
	defer a.mu.Unlock()
	a.status.pending = pending
	switch {
	case !pending || reason == "":
		a.status.unresolvedSince, a.status.unresolved = time.Time{}, ""
	case a.status.unresolved == "":
		a.status.unresolvedSince, a.status.unresolved = time.Now().UTC(), reason
	default:
		a.status.unresolved = reason
	}
}

// loadPending reads a pending key left by an interrupted rollover. It
// makes no network request: the key is resolved with the CA before any
// account is registered.
func (a *ACMEIssuer) loadPending() {
	if a.keyFile == "" {
		return
	}
	path := a.pendingPath()
	p, garbage := examinePending(path)
	if garbage != nil {
		p = a.dropGarbagePending(path, garbage)
	}
	a.pending = p
	switch {
	case p == nil:
		return
	case p.broken != "":
		a.setPending(true, brokenPendingReason(p))
		a.log.Error("acme: pending account key unusable; no account is registered until it is removed or fixed", "file", path, "err", p.broken)
		return
	}
	a.setPending(true, "found at start (a rollover was interrupted); not checked with the CA yet")
	a.log.Warn("acme: found the pending account key of an interrupted rollover; it is resolved with the CA before any account is registered", "file", path)
}

// openPendingFile opens a pending key file for reading (tests make it
// fail).
var openPendingFile = os.Open

// examinePending reads the pending key file at path; it returns nil when
// there is none. A file that cannot be examined or read in full (an Lstat,
// open or read error, not a regular file, larger than any key file) comes
// back broken: it may hold the key the CA now binds to the account, so it
// is kept. So does a file that holds a complete PEM block this build cannot
// use as an account key (another build may have written it). garbage is set
// instead when the whole file was read and holds no complete PEM block (it
// is empty or cut short): a pending file is complete and synced before the
// CA is asked, so such a file never reached the CA. Errors name the file,
// never its content.
func examinePending(path string) (p *pendingKey, garbage error) {
	fi, err := os.Lstat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, nil
	case err != nil:
		return &pendingKey{broken: err.Error()}, nil
	case !fi.Mode().IsRegular():
		return &pendingKey{broken: path + " is not a regular file"}, nil
	}
	b, err := readPendingFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, nil
	case err != nil:
		return &pendingKey{broken: err.Error()}, nil
	}
	key, err := ParseKeyPEM(b)
	if err == nil {
		err = checkAccountKey(key)
	}
	if err != nil {
		err = fmt.Errorf("%s: %w", path, err)
		if block, _ := pem.Decode(b); block != nil {
			return &pendingKey{broken: err.Error()}, nil
		}
		return nil, err
	}
	// The key change was sent right after the file was written, and
	// abandoned at most one request timeout later.
	return &pendingKey{key: key, since: fi.ModTime().Add(acmeRequestTimeout)}, nil
}

// readPendingFile reads all of a pending key file, or fails.
func readPendingFile(path string) ([]byte, error) {
	f, err := openPendingFile(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxPendingFileSize+1))
	switch {
	case err != nil:
		return nil, fmt.Errorf("reading %s: %w", path, err)
	case len(b) > maxPendingFileSize:
		return nil, fmt.Errorf("%s is larger than %d bytes, more than any key file", path, maxPendingFileSize)
	}
	return b, nil
}

// brokenPendingReason is the unresolved reason of a broken pending key.
func brokenPendingReason(p *pendingKey) string {
	return "the pending key file cannot be used: " + p.broken
}

// dropGarbagePending removes a pending key file that was read in full and
// holds no usable key (it never reached the CA). It returns the pending key
// to keep: nil, or a broken one if the removal failed.
func (a *ACMEIssuer) dropGarbagePending(path string, garbage error) *pendingKey {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return &pendingKey{broken: fmt.Sprintf("%v; removing it failed: %v", garbage, err)}
	}
	syncDir(filepath.Dir(path))
	a.log.Error("acme: removed a pending account key file that holds no usable key (the rollover never reached the CA)", "file", path, "err", garbage)
	return nil
}

// resolveDue reports whether an issuance should check the pending key with
// the CA now. Callers hold regSem.
func (a *ACMEIssuer) resolveDue() bool {
	return a.lastResolve.IsZero() || time.Since(a.lastResolve) >= pendingResolveEvery
}

// unresolvedErr is the error of an issuance or rollover blocked by a
// pending key (an issuance's is shown to the zone's readers). Callers hold
// regSem.
func (a *ACMEIssuer) unresolvedErr() error {
	a.mu.Lock()
	reason := a.status.unresolved
	a.mu.Unlock()
	if reason == "" {
		reason = "not checked with the CA yet"
	}
	return fmt.Errorf("%w (%s; the pending key is kept in %s, next to the account key file, and no account is registered meanwhile)", ErrRolloverUnresolved, reason, a.pendingName())
}

// ResolvePendingAccountKey checks a pending account key with the CA (see
// the rollover description above). pending reports whether one is still
// kept afterwards; err is the failure of a check, if any.
func (a *ACMEIssuer) ResolvePendingAccountKey(ctx context.Context) (pending bool, err error) {
	select {
	case a.regSem <- struct{}{}:
	case <-ctx.Done():
		return false, ctx.Err()
	}
	defer func() { <-a.regSem }()
	if a.pending == nil {
		return false, nil
	}
	if err := a.resolveLocked(ctx); err != nil {
		return a.pending != nil, err
	}
	return a.pending != nil, nil
}

// resolveLocked checks the pending key with the CA and acts on the answer.
// It returns the error of a failed check. Callers hold regSem.
func (a *ACMEIssuer) resolveLocked(ctx context.Context) error {
	p := a.pending
	if p == nil {
		return nil
	}
	a.lastResolve = time.Now()
	path := a.pendingPath()
	if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
		// Removed by the operator (after checking the CA).
		a.pending = nil
		a.setPending(false, "")
		a.log.Warn("acme: the pending account key was removed by the operator; keeping the current key", "file", path)
		return nil
	}
	if p.broken != "" {
		// Read it again: a file fixed meanwhile (its permissions, a
		// transient read error) is resolved without a restart.
		np, garbage := examinePending(path)
		if garbage != nil {
			np = a.dropGarbagePending(path, garbage)
		}
		switch {
		case np == nil:
			a.pending = nil
			a.setPending(false, "")
			return nil
		case np.broken != "":
			a.pending = np
			a.confirmCurrentLocked(ctx)
			return a.unresolved(errors.New(brokenPendingReason(np)))
		}
		a.log.Info("acme: the pending account key file can be read now; resolving it with the CA", "file", path)
		a.pending, p = np, np
	}
	cur := a.cur.Load()
	pURL, pFound, err := a.probe(ctx, p.key)
	if err != nil {
		return a.unresolved(fmt.Errorf("checking the pending key with the CA: %w", err))
	}
	if pFound {
		cURL, cFound, _ := a.probe(ctx, cur.client.Key)
		attrs := []any{"account", pURL, "file", a.keyFile}
		if cFound && cURL != pURL {
			// A build that does not resolve pending keys registered the
			// current key again after a crash: the pending key wins.
			attrs = append(attrs, "unused_account_of_previous_key", cURL)
		}
		warn := a.promoteLocked(p.key, pURL)
		a.log.Info("acme: pending account key resolved: the CA has the new key; it is now the account key", attrs...)
		if warn != "" {
			a.log.Warn("acme: "+warn, "file", a.keyFile)
		}
		return nil
	}
	cURL, cFound, err := a.probe(ctx, cur.client.Key)
	if err != nil {
		return a.unresolved(fmt.Errorf("checking the current key with the CA: %w", err))
	}
	decisive := !p.since.IsZero() && !time.Now().Before(p.since.Add(a.confirmDelay))
	if cFound {
		// The current account is known: issuances may go on with it while
		// the pending key waits (if the CA moved to the pending key after
		// all, their requests fail and nothing else happens).
		a.registered = true
		a.setAccountURL(cURL)
	}
	if !decisive {
		due := p.since.Add(a.confirmDelay)
		what := "the CA knows neither key"
		if cFound {
			what = "the CA has the current key, not the pending one"
		}
		a.setPending(true, fmt.Sprintf("%s; a key change may still be in flight, so the pending key is given up by a check from %s on", what, due.UTC().Format(time.RFC3339)))
		return nil
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return a.unresolved(fmt.Errorf("removing the pending key: %w", err))
	}
	syncDir(filepath.Dir(path))
	a.pending = nil
	a.setPending(false, "")
	if cFound {
		a.log.Info("acme: pending account key resolved: the CA kept the current key; removed the pending key", "account", cURL, "file", path)
		return nil
	}
	a.registered = false
	a.log.Warn("acme: pending account key resolved: the CA knows neither key (reset?); removed the pending key; the current key is registered again", "file", path)
	return nil
}

// confirmCurrentLocked lets issuances go on with the current key while the
// pending key file cannot be used, if the CA still has the account of the
// current key. Once it does, nothing is asked again until an issuance finds
// the account gone (forgetAccount). Callers hold regSem.
func (a *ACMEIssuer) confirmCurrentLocked(ctx context.Context) {
	if a.registered {
		return
	}
	if url, found, err := a.probe(ctx, a.cur.Load().client.Key); err == nil && found {
		a.registered = true
		a.setAccountURL(url)
	}
}

// unresolved records a failed check and returns err.
func (a *ACMEIssuer) unresolved(err error) error {
	a.mu.Lock()
	prev := a.status.unresolved
	a.mu.Unlock()
	a.setPending(true, err.Error())
	if prev != err.Error() {
		a.log.Warn("acme: pending account key unresolved", "file", a.pendingPath(), "err", err)
	}
	return err
}

// probe asks the CA whether key has an account (newAccount with
// onlyReturnExisting).
func (a *ACMEIssuer) probe(ctx context.Context, key crypto.Signer) (url string, found bool, err error) {
	acct, err := a.newClient(key, "").GetReg(ctx, "")
	switch {
	case errors.Is(err, acme.ErrNoAccount):
		return "", false, nil
	case err != nil:
		return "", false, a.redact(err)
	}
	return acct.URI, true, nil
}

// promoteLocked makes key the account key: the pending file is renamed
// over the key file and issuances switch to a client for key. It returns
// a warning if the file could not be moved (the key is used anyway; the
// next start promotes the file). Callers hold regSem.
func (a *ACMEIssuer) promoteLocked(key crypto.Signer, accountURL string) (warning string) {
	path := a.pendingPath()
	if err := os.Rename(path, a.keyFile); err != nil {
		warning = fmt.Sprintf("the new key is in %s: moving it into place failed (%v); the next start moves it", path, err)
	} else {
		syncDir(filepath.Dir(a.keyFile))
	}
	old := a.cur.Load()
	prevTP, _ := acme.JWKThumbprint(old.client.Key.Public())
	a.cur.Store(&acmeAccount{client: a.newClient(key, accountURL), gen: old.gen + 1})
	a.registered = true
	a.pending = nil
	a.setPending(false, "")
	a.mu.Lock()
	a.status.accountURL = accountURL
	a.status.lastRollover = &LastAccountRollover{At: time.Now().UTC(), PreviousKeyThumbprint: prevTP}
	a.mu.Unlock()
	return warning
}

// RolloverAccountKey replaces the ACME account key (see the description
// above). expectThumbprint, if not "", is the thumbprint the caller
// believes current: another one fails with *KeyChangedError, so a retried
// request does not roll the key over twice. Errors: ErrRolloverBusy,
// ErrRolloverUnavailable (no key file, a symbolic link, no account at the
// CA yet), *RolloverRefusedError (nothing changed), ErrRolloverUnresolved
// (the outcome is not known; the pending key is kept).
func (a *ACMEIssuer) RolloverAccountKey(ctx context.Context, expectThumbprint string) (*AccountRollover, error) {
	if !a.rolling.CompareAndSwap(false, true) {
		return nil, ErrRolloverBusy
	}
	defer a.rolling.Store(false)
	select {
	case a.regSem <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-a.regSem }()
	if err := a.checkKeyFile(); err != nil {
		return nil, err
	}
	if a.pending != nil {
		_ = a.resolveLocked(ctx)
		if a.pending != nil {
			return nil, a.unresolvedErr()
		}
	}
	path := a.pendingPath()
	if _, err := os.Lstat(path); err == nil {
		return nil, fmt.Errorf("%w: %s exists (a promotion could not move it); restart the control plane to resolve it", ErrRolloverUnavailable, path)
	}
	cur := a.cur.Load()
	oldTP, err := acme.JWKThumbprint(cur.client.Key.Public())
	if err != nil {
		return nil, fmt.Errorf("certs: account key thumbprint: %w", err)
	}
	if expectThumbprint != "" && expectThumbprint != oldTP {
		return nil, &KeyChangedError{Current: oldTP}
	}
	// The account URL: x/crypto would look it up itself, but would report
	// any failure of the lookup as "no account".
	kid := a.accountURL()
	if kid == "" {
		url, found, err := a.probe(ctx, cur.client.Key)
		switch {
		case err != nil:
			return nil, &RolloverRefusedError{Err: fmt.Errorf("looking up the account of the current key: %w", err)}
		case !found:
			return nil, fmt.Errorf("%w: the CA has no account for the current key yet; the first issuance registers it", ErrRolloverUnavailable)
		}
		kid = url
		a.setAccountURL(url)
		a.registered = true
	}
	newKey, err := generateLike(cur.client.Key)
	if err != nil {
		return nil, err
	}
	if err := writePendingKey(path, newKey); err != nil {
		return nil, fmt.Errorf("%w: writing the pending key: %v", ErrRolloverUnavailable, err)
	}
	a.pending = &pendingKey{key: newKey}
	a.setPending(true, "")
	rc := a.newClient(cur.client.Key, kid)
	rc.RetryBackoff = noRetry // one request: an error is that request's
	err = a.redact(keyChange(ctx, rc, newKey))
	res := &AccountRollover{AccountURL: kid, KeyType: KeyType(newKey), PreviousKeyThumbprint: oldTP, Warnings: []string{}}
	res.KeyThumbprint, _ = acme.JWKThumbprint(newKey.Public())
	switch {
	case err == nil:
		if w := a.promoteLocked(newKey, kid); w != "" {
			res.Warnings = append(res.Warnings, w)
		}
	case refused(err):
		a.pending = nil
		a.setPending(false, "")
		if rerr := os.Remove(path); rerr != nil {
			a.log.Error("acme: removing the pending account key the CA refused failed; remove it by hand", "file", path, "err", rerr)
		}
		syncDir(filepath.Dir(path))
		a.log.Warn("acme: the CA refused the account key rollover; nothing changed", "err", err)
		return nil, &RolloverRefusedError{Err: err}
	default:
		// Ambiguous: the CA may have applied the change or may still.
		a.pending.since = time.Now()
		a.log.Warn("acme: the outcome of the account key change is not known; checking with the CA", "err", err)
		pctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), probeTimeout)
		perr := a.resolveLocked(pctx)
		cancel()
		switch {
		case a.pending != nil:
			if perr == nil {
				a.setPending(true, fmt.Sprintf("the key change failed (%v) and the CA does not report the new key yet", err))
			}
			return nil, fmt.Errorf("%w: the key change failed (%v); the pending key is kept in %s and resolved with the CA", ErrRolloverUnresolved, err, path)
		case a.cur.Load().gen == cur.gen:
			return nil, &RolloverRefusedError{Err: fmt.Errorf("the key change failed (%v) and a check found the CA kept the current key", err)}
		}
		res.Warnings = append(res.Warnings, fmt.Sprintf("the CA's answer to the key change was lost (%v); a check found the new key active", err))
	}
	res.At = time.Now().UTC()
	res.Warnings = append(res.Warnings, fmt.Sprintf("%s now holds the new account key; if it is provisioned from a secret store, store the new key there: restoring the previous key makes the CA treat it as unknown and a new account would be registered", a.keyFile))
	a.log.Info("acme: account key rolled over", "account", kid, "key_type", res.KeyType, "thumbprint", res.KeyThumbprint, "previous_thumbprint", oldTP)
	return res, nil
}

// checkKeyFile refuses a rollover that could not replace the key file.
func (a *ACMEIssuer) checkKeyFile() error {
	if a.keyFile == "" {
		return fmt.Errorf("%w: the account key was not loaded from a file", ErrRolloverUnavailable)
	}
	fi, err := os.Lstat(a.keyFile)
	switch {
	case err != nil:
		return fmt.Errorf("%w: %v", ErrRolloverUnavailable, err)
	case fi.Mode()&fs.ModeSymlink != 0:
		return fmt.Errorf("%w: %s is a symbolic link; a rollover would replace the link", ErrRolloverUnavailable, a.keyFile)
	case !fi.Mode().IsRegular():
		return fmt.Errorf("%w: %s is not a regular file", ErrRolloverUnavailable, a.keyFile)
	}
	return nil
}

// keyChange sends the key change, retrying only a bad nonce (refused
// before processing).
func keyChange(ctx context.Context, c *acme.Client, newKey crypto.Signer) error {
	var err error
	for range maxKeyChangeAttempts {
		if err = c.AccountKeyRollover(ctx, newKey); err == nil || !isBadNonce(err) {
			return err
		}
	}
	return err
}

func isBadNonce(err error) bool {
	var ae *acme.Error
	return errors.As(err, &ae) && ae.ProblemType == "urn:ietf:params:acme:error:badNonce"
}

// refused reports whether err is the CA's definite refusal of a request
// it did not apply: a 4xx problem other than 408, 409 (the new key is
// bound already: possibly by this change), 429 or a bad nonce.
func refused(err error) bool {
	var ae *acme.Error
	if !errors.As(err, &ae) || isBadNonce(err) {
		return false
	}
	switch c := ae.StatusCode; {
	case c < 400 || c >= 500:
		return false
	case c == http.StatusRequestTimeout || c == http.StatusConflict || c == http.StatusTooManyRequests:
		return false
	}
	return true
}

// noRetry makes an acme.Client send each request once.
func noRetry(int, *http.Request, *http.Response) time.Duration { return 0 }

// generateLike generates a key of the type of k: ECDSA on the same curve,
// or RSA of the same size (at least 2048 bits).
func generateLike(k crypto.Signer) (crypto.Signer, error) {
	switch pub := k.Public().(type) {
	case *ecdsa.PublicKey:
		return ecdsa.GenerateKey(pub.Curve, rand.Reader)
	case *rsa.PublicKey:
		return rsa.GenerateKey(rand.Reader, max(pub.N.BitLen(), 2048))
	}
	return nil, fmt.Errorf("certs: unsupported ACME account key type %T", k)
}

// KeyType names the type of an account key: "ecdsa-p256", "ecdsa-p384",
// "ecdsa-p521", "rsa-<bits>", or "unknown".
func KeyType(k crypto.Signer) string {
	switch pub := k.Public().(type) {
	case *ecdsa.PublicKey:
		switch pub.Curve {
		case elliptic.P256():
			return "ecdsa-p256"
		case elliptic.P384():
			return "ecdsa-p384"
		case elliptic.P521():
			return "ecdsa-p521"
		}
		return "ecdsa"
	case *rsa.PublicKey:
		return "rsa-" + strconv.Itoa(pub.N.BitLen())
	}
	return "unknown"
}

// writePendingKey writes key to path: a new file (never over an existing
// one), mode 0600, synced with its directory before it returns, so that
// the CA is never asked about a key the disk could lose. A partial file is
// removed.
func writePendingKey(path string, key crypto.Signer) error {
	b, err := EncodeKeyPEM(key)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(path)
		return err
	}
	syncDir(filepath.Dir(path))
	return nil
}

// syncDir makes a rename or removal in dir durable (best effort: not every
// platform syncs directories).
func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}

// AccountPublicKey returns the public half of the account key in use: after
// a rollover that is the new key.
func (a *ACMEIssuer) AccountPublicKey() crypto.PublicKey { return a.cur.Load().client.Key.Public() }

// AccountStatus returns the account's public facts.
func (a *ACMEIssuer) AccountStatus() AccountStatus {
	cur := a.cur.Load()
	st := AccountStatus{KeyType: KeyType(cur.client.Key), KeyFile: a.keyFile}
	st.KeyThumbprint, _ = acme.JWKThumbprint(cur.client.Key.Public())
	a.mu.Lock()
	defer a.mu.Unlock()
	st.AccountURL = a.status.accountURL
	if st.Pending = a.status.pending; st.Pending {
		st.PendingFile = a.pendingPath()
	}
	st.UnresolvedSince, st.Unresolved = a.status.unresolvedSince, a.status.unresolved
	if r := a.status.lastRollover; r != nil {
		c := *r
		st.LastRollover = &c
	}
	return st
}

// AccountWarnings returns the alarm of a pending key whose outcome is not
// known (acme_account_key_rollover_unresolved), or nothing.
func (a *ACMEIssuer) AccountWarnings() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.status.pending || a.status.unresolved == "" {
		return nil
	}
	return []string{fmt.Sprintf("ACME account key rollover unresolved since %s: %s; the pending key is kept in %s, next to the account key file, and no ACME account is registered meanwhile (acme_account_key_rollover_unresolved)",
		a.status.unresolvedSince.Format(time.RFC3339), a.status.unresolved, a.pendingName())}
}
