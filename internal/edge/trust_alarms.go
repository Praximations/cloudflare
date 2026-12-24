package edge

import (
	"errors"
	"io/fs"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edge/telemetry"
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
	// verification with the edge's trust policy (Options.TrustedKeys and
	// Options.RequiredSigAlgs: unsigned, without a valid signature for a
	// required algorithm, with an invalid signature by a key of a required
	// algorithm, or with an empty digest), so the edge did not serve it
	// and, until its source delivers a config that verifies, serves
	// nothing. Typical after an algorithm was required (or a key removed)
	// before the control plane signed with it: trust settings are read at
	// start only, so it is the restarted edges that go dark, and the
	// source's configs are rejected for the same reason. Trusting a new key
	// or algorithm alone never raises it (only requiring does). Cleared
	// when a verified config is installed.
	AlarmLKGUntrusted = "lkg_untrusted"
	// AlarmLKGCorrupt: the last-known-good file exists but could not be
	// read back intact at start: its content does not match its digest
	// (tampered with, or corrupted on disk), it is not a valid config
	// encoding (truncated, garbage), it holds a schema this build does not
	// support (written by a newer build), or it cannot be read at all. The
	// edge serves nothing from it, so it cannot fail static until its
	// source delivers a config; the error log line names the file and the
	// cause. A separate alarm from lkg_untrusted because the remedy is
	// another: not the trust settings, but the disk or whoever wrote the
	// file. Cleared once a new last-known-good file is written (a config
	// passed its watchdog window).
	AlarmLKGCorrupt = "lkg_corrupt"
	// AlarmSigAlgUnsignedPrefix + alg: alg is trusted (a -trusted-key-file
	// of it) but not required (Options.RequiredSigAlgs), and the live or
	// the last-known-good config carries no valid signature of it: configs
	// are accepted without it, and requiring it now would reject them (and
	// a restart would refuse the last-known-good file: lkg_untrusted). Have
	// the control plane sign with it. Expected during a migration, between
	// trusting the algorithm and dual-signing.
	AlarmSigAlgUnsignedPrefix = "sig_alg_unsigned:"
	// AlarmSigAlgRequirablePrefix + alg: alg is trusted but not required,
	// and the live config and the config the last-known-good file holds
	// (read from it at start, or last written to it; not a config whose
	// write failed) both carry a valid signature of it: it can be
	// required now (restart the edge with it
	// among Options.RequiredSigAlgs, -require-sig-alg), which is when it
	// starts protecting anything (until then a config stripped of its
	// signature is accepted). Make sure the control plane keeps signing
	// with it (RolloutState.KeysSince) and every edge reports this alarm
	// first.
	AlarmSigAlgRequirablePrefix = "sig_alg_requirable:"
)

// maxSigVerdicts bounds the verdicts trustState keeps: the live, last
// good and previous configs, and a few more recently verified ones.
const maxSigVerdicts = 8

// Reasons of edge_config_sig_unverified_total.
const (
	sigUnsigned = "unsigned" // no signature by a trusted key of the algorithm
	sigInvalid  = "invalid"  // one, but it does not verify (or claims another alg)
	sigVerified = "verified" // a valid one (transition logging only)
)

// trustState is the edge's trust policy and the state of the trust
// alarms (Edge.trust).
type trustState struct {
	// policy is fixed by New (edgeconfig.NewTrustPolicy); optional are
	// its trusted algorithms that it does not require.
	policy   edgeconfig.TrustPolicy
	optional []string

	lkgUntrusted atomic.Bool // the LKG read at start failed verification
	lkgCorrupt   atomic.Bool // the LKG file could not be read back intact

	mu sync.Mutex
	// verdicts are the optional algorithms' verdicts of the last verified
	// configs, oldest first.
	verdicts []sigVerdict
	// logged is the last verdict logged per optional algorithm.
	logged map[string]string
	// lkg is the verdict of the config the last-known-good file holds:
	// the one read from it at start, or the one last written to it (nil:
	// none). Not Edge.good, which is set before the file is written and
	// stays set when the write fails (lkg_write_failed).
	lkg *sigVerdict
	// unverified counts accepted configs without a valid signature of an
	// optional algorithm (edge_config_sig_unverified_total{alg,reason}).
	unverified *telemetry.CounterVec
}

// sigVerdict is what one verified config's signatures prove for the
// optional algorithms: alg -> sigVerified, sigUnsigned or sigInvalid.
type sigVerdict struct {
	ver    configsync.Version
	digest string
	algs   map[string]string
}

// untrustedError marks a verification failure in verifyAndBuild, so load
// can tell a config that is not trusted from one that does not build. Its
// message is the verifier's.
type untrustedError struct{ err error }

func (e *untrustedError) Error() string { return e.err.Error() }
func (e *untrustedError) Unwrap() error { return e.err }

// initTrust installs the trust policy New validated, registers the trust
// metrics and logs the policy. Called once by New.
func (e *Edge) initTrust(p edgeconfig.TrustPolicy) {
	t := &e.trust
	t.policy, t.optional = p, p.Optional()
	t.logged = make(map[string]string, len(t.optional))
	t.unverified = e.reg.Counter("edge_config_sig_unverified_total",
		"Configs accepted without a valid signature of a trusted algorithm that is not required (reason unsigned: no signature by a trusted key of it; invalid: one that does not verify).",
		"alg", "reason")
	e.reg.GaugeFunc("edge_sig_algs_unsigned", "Trusted signature algorithms that are not required and that the live or last-known-good config carries no valid signature of (alarm sig_alg_unsigned:<alg>): do not require them yet.", func() float64 {
		u, _ := e.optionalAlgStates()
		return float64(u)
	})
	e.reg.GaugeFunc("edge_sig_algs_requirable", "Trusted signature algorithms that are not required and that the live and last-known-good configs carry a valid signature of (alarm sig_alg_requirable:<alg>): they can be required.", func() float64 {
		_, r := e.optionalAlgStates()
		return float64(r)
	})
	if len(p.Keys) == 0 {
		return
	}
	e.log.Info("config signature policy", "required", p.Required, "trusted", p.Keys.Algorithms(), "trusted_not_required", t.optional)
	for _, alg := range t.optional {
		e.log.Info("signature algorithm trusted but not yet required: configs without its signature are accepted; require it (-require-sig-alg "+alg+", keeping the algorithms already required; ed25519 stays required while an ed25519 key is trusted) once every edge reports "+AlarmSigAlgRequirablePrefix+alg,
			"alg", alg)
	}
}

// verifyTrust checks cfg against the trust policy (verifyAndBuild). A
// failure is an *untrustedError; on success the optional algorithms'
// verdicts are kept for the sig_alg alarms.
func (e *Edge) verifyTrust(cfg *edgeconfig.Config) error {
	checks, err := e.trust.policy.Verify(cfg)
	if err != nil {
		return &untrustedError{err}
	}
	e.trust.record(cfg, checks)
	return nil
}

// record keeps the optional algorithms' verdicts of a verified config.
func (t *trustState) record(cfg *edgeconfig.Config, checks []edgeconfig.AlgCheck) {
	if len(t.optional) == 0 {
		return
	}
	v := sigVerdict{ver: configsync.Of(cfg), digest: cfg.Digest, algs: make(map[string]string, len(t.optional))}
	for _, alg := range t.optional {
		v.algs[alg] = sigUnsigned
	}
	for _, ch := range checks {
		if _, ok := v.algs[ch.Alg]; !ok {
			continue
		}
		switch {
		case ch.Verified:
			v.algs[ch.Alg] = sigVerified
		case ch.Signed:
			v.algs[ch.Alg] = sigInvalid
		}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.verdicts = slices.DeleteFunc(t.verdicts, func(x sigVerdict) bool { return x.ver == v.ver && x.digest == v.digest })
	if len(t.verdicts) == maxSigVerdicts {
		t.verdicts = slices.Delete(t.verdicts, 0, 1)
	}
	t.verdicts = append(t.verdicts, v)
}

// verdictOf returns the verdict of optional algorithm alg for the config
// (ver, digest), sigUnsigned when it is not known. t.mu held.
func (t *trustState) verdictOfLocked(ver configsync.Version, digest, alg string) string {
	for i := len(t.verdicts) - 1; i >= 0; i-- {
		if v := t.verdicts[i]; v.ver == ver && v.digest == digest {
			if s, ok := v.algs[alg]; ok {
				return s
			}
		}
	}
	return sigUnsigned
}

// noteInstalled counts and logs the optional algorithms' verdicts of the
// config just installed (noteVerifiedInstall): each change of an
// algorithm's verdict is logged once (warn without a valid signature,
// info with one).
func (t *trustState) noteInstalled(log *slog.Logger, g *generation) {
	if len(t.optional) == 0 {
		return
	}
	t.mu.Lock()
	type change struct{ alg, verdict string }
	var changes []change
	for _, alg := range t.optional {
		s := t.verdictOfLocked(g.ver, g.cfg.Digest, alg)
		if s != sigVerified {
			t.unverified.With(alg, s).Inc()
		}
		if t.logged[alg] != s {
			t.logged[alg] = s
			changes = append(changes, change{alg, s})
		}
	}
	t.mu.Unlock()
	for _, c := range changes {
		attrs := []any{"alg", c.alg, "epoch", g.ver.Epoch, "rev", g.ver.Rev}
		switch c.verdict {
		case sigUnsigned:
			log.Warn("trusted but not yet required; configs are not signed with it (the config was accepted without its signature; do not require it before the control plane signs with it)",
				append(attrs, "alarm", AlarmSigAlgUnsignedPrefix+c.alg)...)
		case sigInvalid:
			log.Warn("trusted but not yet required; the config's signature with it does not verify and was ignored (the config was accepted on its required signatures; check the control plane's keys and this edge's trust files)",
				append(attrs, "alarm", AlarmSigAlgUnsignedPrefix+c.alg)...)
		default:
			log.Info("trusted but not yet required; configs are signed with it: it can be required once the last-known-good config is signed with it too (alarm "+AlarmSigAlgRequirablePrefix+c.alg+")",
				attrs...)
		}
	}
}

// notePersisted records that the last-known-good file holds the config
// (ver, digest), verified by verifyTrust (loadLKG, writeLKG): its
// optional algorithms' verdicts become the LKG side of the sig_alg
// alarms. A config whose verdict is no longer kept counts as unsigned.
func (t *trustState) notePersisted(ver configsync.Version, digest string) {
	if len(t.optional) == 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	v := sigVerdict{ver: ver, digest: digest, algs: make(map[string]string, len(t.optional))}
	for _, alg := range t.optional {
		v.algs[alg] = t.verdictOfLocked(ver, digest, alg)
	}
	t.lkg = &v
}

// optionalAlgStates counts the optional algorithms in each sig_alg alarm
// (edge_sig_algs_unsigned, edge_sig_algs_requirable).
func (e *Edge) optionalAlgStates() (unsigned, requirable int) {
	if len(e.trust.optional) == 0 {
		return 0, 0
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, a := range e.sigAlgAlarmsLocked() {
		if strings.HasPrefix(a, AlarmSigAlgRequirablePrefix) {
			requirable++
		} else {
			unsigned++
		}
	}
	return unsigned, requirable
}

// sigAlgAlarmsLocked returns the sig_alg alarms: one per optional
// algorithm once a config is live; requirable when the live config and,
// with a StateDir, the config the last-known-good file holds (t.lkg; the
// live one alone while the file holds none) carry a valid signature of
// it. e.mu held.
func (e *Edge) sigAlgAlarmsLocked() []string {
	t := &e.trust
	if len(t.optional) == 0 || e.cur == nil {
		return nil
	}
	cur := e.cur.gen
	t.mu.Lock()
	defer t.mu.Unlock()
	var lkg *sigVerdict
	if e.o.StateDir != "" {
		lkg = t.lkg
	}
	out := make([]string, 0, len(t.optional))
	for _, alg := range t.optional {
		ok := t.verdictOfLocked(cur.ver, cur.cfg.Digest, alg) == sigVerified &&
			(lkg == nil || lkg.algs[alg] == sigVerified)
		name := clip(alg, maxAlarmIDLen)
		if ok {
			out = append(out, AlarmSigAlgRequirablePrefix+name)
		} else {
			out = append(out, AlarmSigAlgUnsignedPrefix+name)
		}
	}
	return out
}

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
		// No valid signature for a required algorithm: almost always an
		// algorithm required (or a key removed) before the control plane
		// signed with it. Say how to recover, not only what failed.
		attrs = append(attrs, "hint", lkgUnsignedHint)
	}
	e.log.Warn("the last-known-good config fails verification with the trusted keys and is not served (alarm lkg_untrusted); waiting for a verified config from the source", attrs...)
}

// lkgUnsignedHint is the recovery hint of the lkg_untrusted warning when
// the LKG lacks a valid signature for a required algorithm.
const lkgUnsignedHint = "if -trusted-key-file or -require-sig-alg changed, restart with the previous ones, or have the control plane sign with every required algorithm's key first; " +
	"trusting a new key or algorithm never needs this: require an algorithm only once the edges report sig_alg_requirable:<alg>, and before restarting an edge with new trust settings, check that " +
	"`platform check-config -config-file <path> -trusted-key-file <each file> -require-sig-alg <each algorithm>` reports signature_policy accepted"

// noteLKGCorrupt is called by loadLKG when the last-known-good file exists
// but cannot be read back intact: lkg_corrupt is raised and the file, the
// error and its likely cause are logged.
func (e *Edge) noteLKGCorrupt(path string, err error) {
	e.trust.lkgCorrupt.Store(true)
	cause := "the file cannot be read, or is not a valid config encoding (truncated or corrupted)"
	var se *edgeconfig.SchemaError
	switch {
	case errors.Is(err, edgeconfig.ErrDigestMismatch):
		cause = "its content does not match its digest: tampered with, corrupted on disk, or written again by another program (a config with settings this edge does not know must be copied unchanged)"
	case errors.As(err, &se):
		cause = "it holds a schema this build does not support (written by a newer build)"
	case errors.Is(err, fs.ErrPermission):
		cause = "it cannot be read (permissions)"
	}
	e.log.Error("ignoring an unreadable last-known-good config; it is not served, and until the source delivers a config the edge serves nothing (alarm lkg_corrupt)",
		"alarm", AlarmLKGCorrupt, "path", path, "cause", cause, "err", err)
}

// noteLKGWritten is called by writeLKG after a new last-known-good file
// holding gen was written: lkg_corrupt clears, and gen's verdicts become
// the LKG side of the sig_alg alarms.
func (e *Edge) noteLKGWritten(gen *generation) {
	e.trust.lkgCorrupt.Store(false)
	e.trust.notePersisted(gen.ver, gen.cfg.Digest)
}

// noteLKGLoaded is called by loadLKG after the last-known-good file's
// config cfg was loaded: its verdicts become the LKG side of the sig_alg
// alarms.
func (e *Edge) noteLKGLoaded(cfg *edgeconfig.Config) {
	e.trust.notePersisted(configsync.Of(cfg), cfg.Digest)
}

// noteVerifiedInstall is called by load after it installed a config that
// passed verification (e.loadMu held): lkg_untrusted clears, and the
// optional algorithms' verdicts of the config are counted and logged.
func (e *Edge) noteVerifiedInstall() {
	e.trust.lkgUntrusted.Store(false)
	if g := e.live.Load(); g != nil {
		e.trust.noteInstalled(e.log, g)
	}
}

// trustAlarms returns the trust alarms (alarmsLocked; e.mu held).
func (e *Edge) trustAlarms() []string {
	var out []string
	if e.o.WarnUnsignedConfig && len(e.o.TrustedKeys) == 0 {
		out = append(out, AlarmUnsignedConfig)
	}
	if e.trust.lkgUntrusted.Load() {
		out = append(out, AlarmLKGUntrusted)
	}
	if e.trust.lkgCorrupt.Load() {
		out = append(out, AlarmLKGCorrupt)
	}
	return append(out, e.sigAlgAlarmsLocked()...)
}
