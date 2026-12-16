package edge

import (
	"errors"
	"sync/atomic"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// Alarms of config trust (Status.Alarms). Like every alarm they never stop
// serving.
const (
	// AlarmUnsignedConfig: the edge syncs from a remote control plane
	// (Options.WarnUnsignedConfig) without trusted keys, so it accepts any
	// config that whoever controls its control link serves. Raised for as
	// long as the edge runs that way; set -trusted-key-file to clear it.
	AlarmUnsignedConfig = "unsigned_config"
	// AlarmLKGUntrusted: the last-known-good config read at start failed
	// verification with Options.TrustedKeys (unsigned, without a valid
	// signature for every trusted algorithm, with an invalid signature, or
	// with an empty digest), so the edge did not serve it and, until its
	// source delivers a config that verifies, serves nothing. Typical after
	// the trust set was tightened (a new algorithm or key trusted before
	// the control plane signed with it): trust files are read at start
	// only, so it is the restarted edges that go dark, and the source's
	// configs are rejected for the same reason. Cleared when a verified
	// config is installed. An LKG file whose digest does not match its
	// content is refused by the reader before verification (loadLKG: an
	// unreadable file, logged at error) and does not raise it.
	AlarmLKGUntrusted = "lkg_untrusted"
)

// trustState is the state of the trust alarms (Edge.trust).
type trustState struct {
	lkgUntrusted atomic.Bool // the LKG read at start failed verification
}

// untrustedError marks an edgeconfig.Verify failure in verifyAndBuild, so
// load can tell a config that is not trusted from one that does not
// build. Its message is the verifier's.
type untrustedError struct{ err error }

func (e *untrustedError) Error() string { return e.err.Error() }
func (e *untrustedError) Unwrap() error { return e.err }

// noteLKGLoadFailed is called by load when the last-known-good config
// failed to load: a verification failure raises lkg_untrusted and is
// logged once at warn; any other failure is left to the caller as before
// (logged, ignored, not reported as a reject).
func (e *Edge) noteLKGLoadFailed(err error) {
	var u *untrustedError
	if !errors.As(err, &u) {
		return
	}
	if e.trust.lkgUntrusted.Swap(true) {
		return
	}
	attrs := []any{"alarm", AlarmLKGUntrusted, "path", e.lkgPath(), "err", err}
	if errors.Is(err, edgeconfig.ErrUnsigned) {
		// No valid signature for some trusted algorithm: almost always
		// trust files changed before the control plane signed with the
		// new keys. Say how to recover, not only what failed.
		attrs = append(attrs, "hint", lkgUnsignedHint)
	}
	e.log.Warn("the last-known-good config fails verification with the trusted keys and is not served (alarm lkg_untrusted); waiting for a verified config from the source", attrs...)
}

// lkgUnsignedHint is the recovery hint of the lkg_untrusted warning when
// the LKG lacks a valid signature for a trusted algorithm.
const lkgUnsignedHint = "if -trusted-key-file changed, restart with the previous trust files, or have the control plane sign with the new keys first; " +
	"before restarting an edge with new trust files, check that `platform check-config -config-file <path> -trusted-key-file <each new file>` reports signature_policy accepted"

// noteVerifiedInstall is called by load after it installed a config that
// passed verification: lkg_untrusted clears.
func (e *Edge) noteVerifiedInstall() {
	e.trust.lkgUntrusted.Store(false)
}

// trustAlarms returns the trust alarms (alarmsLocked).
func (e *Edge) trustAlarms() []string {
	var out []string
	if e.o.WarnUnsignedConfig && len(e.o.TrustedKeys) == 0 {
		out = append(out, AlarmUnsignedConfig)
	}
	if e.trust.lkgUntrusted.Load() {
		out = append(out, AlarmLKGUntrusted)
	}
	return out
}
