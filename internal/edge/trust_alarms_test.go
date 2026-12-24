package edge

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

func TestUnsignedConfigAlarm(t *testing.T) {
	keys := edgeconfig.NewKeys(mustPub(t))
	for _, tc := range []struct {
		name string
		warn bool
		keys edgeconfig.Keys
		want bool
	}{
		{"synced from a control plane without trusted keys", true, nil, true},
		{"synced from a control plane with trusted keys", true, keys, false},
		{"development (no warning asked)", false, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEdge(t, Options{WarnUnsignedConfig: tc.warn, TrustedKeys: tc.keys})
			if got := slices.Contains(e.Status().Alarms, AlarmUnsignedConfig); got != tc.want {
				t.Fatalf("alarms %v, want unsigned_config %v", e.Status().Alarms, tc.want)
			}
		})
	}
}

// An LKG that fails verification at start raises lkg_untrusted (and is
// still not reported as a rejected config); an LKG that fails for another
// reason does not. A verified config clears the alarm.
func TestLKGUntrustedAlarm(t *testing.T) {
	origin := newOrigin(t, "a")
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	sign := func(c *edgeconfig.Config, k ed25519.PrivateKey) *edgeconfig.Config {
		if err := edgeconfig.Sign(c, k); err != nil {
			t.Fatal(err)
		}
		return c
	}
	trusted := edgeconfig.NewKeys(pub)
	// A second algorithm required before the control plane signed with
	// it (the migration order reversed). Trusting it alone is harmless:
	// see TestRestartTrustingNewAlgorithmKeepsServing.
	both := trustBoth(t, pub)

	for _, tc := range []struct {
		name     string
		keys     edgeconfig.Keys
		required []string
		lkg      func() *edgeconfig.Config
		want     bool
	}{
		{"signed by an untrusted key", trusted, nil, func() *edgeconfig.Config { return sign(testConfig(t, 5, origin.URL), otherPriv) }, true},
		{"unsigned", trusted, nil, func() *edgeconfig.Config { return testConfig(t, 5, origin.URL) }, true},
		{"missing a required algorithm", both, bothAlgs, func() *edgeconfig.Config { return sign(testConfig(t, 5, origin.URL), priv) }, true},
		{"missing a trusted algorithm that is not required", both, nil, func() *edgeconfig.Config { return sign(testConfig(t, 5, origin.URL), priv) }, false},
		{"invalid signature by a trusted key", trusted, nil, func() *edgeconfig.Config {
			c := sign(testConfig(t, 5, origin.URL), priv)
			c.Rev = 6 // relabelled
			return c
		}, true},
		{"empty digest", trusted, nil, func() *edgeconfig.Config {
			c := sign(testConfig(t, 5, origin.URL), priv)
			c.Digest = "" // Decode checks a digest only when one is present
			return c
		}, true},
		{"does not build", trusted, nil, func() *edgeconfig.Config {
			return sign(testConfig(t, 5, origin.URL, func(c *edgeconfig.Config) { c.Pools = append(c.Pools, c.Pools[0]) }), priv)
		}, false},
		{"verification disabled", nil, nil, func() *edgeconfig.Config {
			return testConfig(t, 5, origin.URL, func(c *edgeconfig.Config) { c.Pools = append(c.Pools, c.Pools[0]) })
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeRaw(t, filepath.Join(dir, lkgFile), tc.lkg())
			e := newTestEdge(t, Options{StateDir: dir, TrustedKeys: tc.keys, RequiredSigAlgs: tc.required})
			if tc.name == "missing a trusted algorithm that is not required" {
				// Trusting an algorithm never rejects: the LKG is served.
				if _, ok := e.loadLKG(); !ok || slices.Contains(e.Status().Alarms, AlarmLKGUntrusted) {
					t.Fatalf("the LKG did not load: alarms %v", e.Status().Alarms)
				}
				return
			}
			if _, ok := e.loadLKG(); ok {
				t.Fatal("the LKG loaded")
			}
			st := e.Status()
			if got := slices.Contains(st.Alarms, AlarmLKGUntrusted); got != tc.want {
				t.Fatalf("alarms %v, want lkg_untrusted %v", st.Alarms, tc.want)
			}
			if st.Rejected != nil || st.Error != "" {
				t.Fatalf("the LKG was reported as a rejected config: %+v", st)
			}
			if !tc.want {
				return
			}
			// A config that fails verification keeps the alarm; a
			// verified one clears it.
			if err := e.Load(testConfig(t, 6, origin.URL)); err == nil && tc.keys != nil {
				t.Fatal("unsigned config loaded")
			}
			if !slices.Contains(e.Status().Alarms, AlarmLKGUntrusted) {
				t.Fatal("a rejected config cleared lkg_untrusted")
			}
			mustLoad(t, e, dualSign(t, sign(testConfig(t, 7, origin.URL), priv)))
			if alarms := e.Status().Alarms; slices.Contains(alarms, AlarmLKGUntrusted) {
				t.Fatalf("alarm not cleared by a verified config: %v", alarms)
			}
		})
	}
}

// At start, with the control plane unreachable, an edge whose LKG is
// signed by a key it no longer trusts serves nothing and says why
// (lkg_untrusted, not ready); once its source delivers a verified config
// it serves it and the alarm clears.
func TestLKGUntrustedAtStart(t *testing.T) {
	origin := newOrigin(t, "a")
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	_, oldPriv, _ := ed25519.GenerateKey(rand.Reader)
	dir := t.TempDir()
	lkg := testConfig(t, 5, origin.URL)
	if err := edgeconfig.Sign(lkg, oldPriv); err != nil {
		t.Fatal(err)
	}
	if err := configsync.WriteFile(filepath.Join(dir, lkgFile), lkg); err != nil {
		t.Fatal(err)
	}
	next := testConfig(t, 6, origin.URL)
	if err := edgeconfig.Sign(next, priv); err != nil {
		t.Fatal(err)
	}
	reachable := make(chan struct{})
	src := &fakeSource{next: func(ctx context.Context, have configsync.Version) (*edgeconfig.Config, error) {
		select {
		case <-reachable:
		default:
			return nil, errors.New("control plane unreachable")
		}
		if have.Rev >= next.Rev {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return next, nil
	}}
	e := newTestEdge(t, Options{Source: src, StateDir: dir, TrustedKeys: edgeconfig.NewKeys(pub), Listeners: Listeners{HTTP: listen(t)}})
	runEdge(t, e)
	waitFor(t, 5*time.Second, "listeners open", e.serving.Load)
	if e.Ready() {
		t.Fatal("ready without a config")
	}
	if st := e.Status(); !slices.Contains(st.Alarms, AlarmLKGUntrusted) || st.Applied.Rev != 0 || st.Rejected != nil {
		t.Fatalf("status %+v, want lkg_untrusted, nothing applied, no reject", st)
	}
	if _, err := os.Stat(filepath.Join(dir, lkgFile)); err != nil {
		t.Fatalf("the LKG file was touched: %v", err)
	}

	close(reachable)
	waitFor(t, 5*time.Second, "the verified config", e.Ready)
	if st := e.Status(); slices.Contains(st.Alarms, AlarmLKGUntrusted) || st.Applied.Rev != next.Rev {
		t.Fatalf("status %+v, want rev %d and no lkg_untrusted", st, next.Rev)
	}
}

// A config from the source that lacks the signature of one required
// algorithm is rejected and reported, naming the algorithm; the edge
// keeps what it runs (here: nothing). With the algorithm trusted but not
// required, the same config is accepted.
func TestConfigMissingRequiredAlgorithmRejected(t *testing.T) {
	origin := newOrigin(t, "a")
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	keys := trustBoth(t, pub)
	e := newTestEdge(t, Options{TrustedKeys: keys, RequiredSigAlgs: bothAlgs})
	cfg := testConfig(t, 3, origin.URL)
	if err := edgeconfig.Sign(cfg, priv); err != nil {
		t.Fatal(err)
	}
	err := e.Load(cfg)
	if !errors.Is(err, edgeconfig.ErrUnsigned) || !strings.Contains(err.Error(), edgeconfig.AlgTestHMAC) {
		t.Fatalf("Load = %v, want ErrUnsigned naming %s", err, edgeconfig.AlgTestHMAC)
	}
	st := e.Status()
	if st.Rejected == nil || st.Rejected.Rev != 3 || st.Error != err.Error() || e.live.Load() != nil {
		t.Fatalf("status %+v after a config missing the second algorithm", st)
	}
	if slices.Contains(st.Alarms, AlarmLKGUntrusted) {
		t.Fatal("a rejected source config raised lkg_untrusted")
	}

	notRequired := newTestEdge(t, Options{TrustedKeys: keys})
	mustLoad(t, notRequired, cfg)
}

// The migration order reversed: a new algorithm REQUIRED before the
// control plane signs with it. Trust settings are read at start only, so
// the requirement takes effect at a restart, and the restarted edge serves
// nothing (there is no config of the previous run to fail static on): its
// LKG fails verification (lkg_untrusted, not ready) and the source's
// config, though reachable, is rejected and reported, naming the missing
// algorithm. Restarted without the requirement it serves its LKG at once.
// (The preflight that catches this before a restart is cmd/platform's
// TestCheckConfigPreflightOnLKG; the sig_alg_requirable alarm says when
// requiring is safe.)
func TestRestartRequiringUnsignedAlgorithmServesNothing(t *testing.T) {
	origin := newOrigin(t, "a")
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	dir := t.TempDir()
	sign := func(c *edgeconfig.Config) *edgeconfig.Config {
		if err := edgeconfig.Sign(c, priv); err != nil {
			t.Fatal(err)
		}
		return c
	}
	lkg := sign(testConfig(t, 5, origin.URL))
	if err := configsync.WriteFile(filepath.Join(dir, lkgFile), lkg); err != nil {
		t.Fatal(err)
	}
	next := sign(testConfig(t, 6, origin.URL)) // the control plane still signs with ed25519 only
	src := &fakeSource{next: func(ctx context.Context, have configsync.Version) (*edgeconfig.Config, error) {
		if have.Rev >= next.Rev {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return next, nil
	}}
	keys := trustBoth(t, pub)

	e := newTestEdge(t, Options{Source: src, StateDir: dir, TrustedKeys: keys, RequiredSigAlgs: bothAlgs, Listeners: Listeners{HTTP: listen(t)}})
	stop := runEdge(t, e)
	waitFor(t, 5*time.Second, "the source's config reported rejected", func() bool {
		r, ok := src.lastReport()
		return ok && r.Rejected != nil && r.Rejected.Rev == next.Rev
	})
	st := e.Status()
	if e.Ready() || st.Applied.Rev != 0 || !slices.Contains(st.Alarms, AlarmLKGUntrusted) ||
		st.Rejected == nil || st.Rejected.Rev != next.Rev || !strings.Contains(st.Error, edgeconfig.AlgTestHMAC) {
		t.Fatalf("restarted requiring an unsigned algorithm: ready %v, status %+v; want not ready, nothing applied, lkg_untrusted, rev %d rejected naming %s",
			e.Ready(), st, next.Rev, edgeconfig.AlgTestHMAC)
	}
	if err := stop(); err != nil {
		t.Fatal(err)
	}

	// Rolled back to the default requirement (the key still trusted): the
	// LKG is served at once.
	back := newTestEdge(t, Options{StateDir: dir, TrustedKeys: keys, Listeners: Listeners{HTTP: listen(t)}})
	runEdge(t, back)
	waitFor(t, 5*time.Second, "the LKG served", back.Ready)
	if st := back.Status(); st.Applied.Rev != lkg.Rev || slices.Contains(st.Alarms, AlarmLKGUntrusted) {
		t.Fatalf("restarted without the requirement: %+v, want rev %d and no lkg_untrusted", st, lkg.Rev)
	}
}

// The lkg_untrusted warning names the file and, when a required algorithm
// lacks a valid signature (required, or a key removed, before the control
// plane signed), how to recover and the check-config preflight; not for a
// tampered signature, which is no migration mistake.
func TestLKGUntrustedWarningHint(t *testing.T) {
	origin := newOrigin(t, "a")
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	both := trustBoth(t, pub)
	signed := func(k ed25519.PrivateKey, mod func(*edgeconfig.Config)) *edgeconfig.Config {
		c := testConfig(t, 5, origin.URL)
		if err := edgeconfig.Sign(c, k); err != nil {
			t.Fatal(err)
		}
		if mod != nil {
			mod(c)
		}
		return c
	}
	for _, tc := range []struct {
		name     string
		keys     edgeconfig.Keys
		required []string
		lkg      *edgeconfig.Config
		hint     bool
	}{
		{"new algorithm required first", both, bothAlgs, signed(priv, nil), true},
		{"new key trusted, old one removed, first", edgeconfig.NewKeys(pub), nil, signed(otherPriv, nil), true},
		{"invalid signature by a trusted key", edgeconfig.NewKeys(pub), nil, signed(priv, func(c *edgeconfig.Config) { c.Rev = 6 }), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, lkgFile)
			writeRaw(t, path, tc.lkg)
			var logs bytes.Buffer
			e := newTestEdge(t, Options{StateDir: dir, TrustedKeys: tc.keys, RequiredSigAlgs: tc.required, Logger: slog.New(slog.NewTextHandler(&logs, nil))})
			if _, ok := e.loadLKG(); ok {
				t.Fatal("the LKG loaded")
			}
			var line string
			for l := range strings.Lines(logs.String()) {
				if strings.Contains(l, "alarm="+AlarmLKGUntrusted) {
					line = l
				}
			}
			if line == "" || !strings.Contains(line, "path="+path) {
				t.Fatalf("no lkg_untrusted warning naming %s in:\n%s", path, logs.String())
			}
			if got := strings.Contains(line, "platform check-config -config-file <path>"); got != tc.hint {
				t.Fatalf("recovery hint %v, want %v: %s", got, tc.hint, line)
			}
		})
	}
}

// The test-only second signature algorithm (edgeconfig.AlgTestHMAC)
// stands for a new algorithm (ML-DSA) in these tests.
func init() { edgeconfig.RegisterTestAlgorithm() }

// testAlgKey is the test-alg key the "control plane" dual-signs with.
var testAlgKey = edgeconfig.TestHMACKey("second algorithm key")

// bothAlgs requires ed25519 and the test algorithm.
var bothAlgs = []string{edgeconfig.AlgEd25519, edgeconfig.AlgTestHMAC}

// trustBoth returns a trust set of the ed25519 key pub and testAlgKey.
func trustBoth(t *testing.T, pub ed25519.PublicKey) edgeconfig.Keys {
	t.Helper()
	keys := edgeconfig.NewKeys(pub)
	if _, err := keys.Add(edgeconfig.AlgTestHMAC, testAlgKey); err != nil {
		t.Fatal(err)
	}
	return keys
}

// dualSign adds a test-alg signature by testAlgKey to c (signed with
// ed25519 already): what a control plane signing with both does.
func dualSign(t *testing.T, c *edgeconfig.Config) *edgeconfig.Config {
	t.Helper()
	if err := edgeconfig.SignWith(c, edgeconfig.NewTestHMACSigner(testAlgKey)); err != nil {
		t.Fatal(err)
	}
	return c
}

// logLines returns the lines of logs containing every one of subs.
func logLines(logs string, subs ...string) []string {
	var out []string
	for l := range strings.Lines(logs) {
		ok := true
		for _, s := range subs {
			ok = ok && strings.Contains(l, s)
		}
		if ok {
			out = append(out, l)
		}
	}
	return out
}

// trustLogBuf is a bytes.Buffer safe for concurrent writes (edge logs).
type trustLogBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *trustLogBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *trustLogBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// GOAL 1 (review finding sig-trust-wrong-order-restart-goes-dark): an
// edge restarted with a key of a NEW algorithm added to its trust set
// before the control plane dual-signs keeps serving its last-known-good
// config at once, with the control plane unreachable, and accepts the
// control plane's ed25519-only configs; it says that the algorithm is
// trusted but configs are not signed with it (alarm, warn line, metrics).
// Under the former rule (every trusted algorithm required) the same
// restart served nothing (lkg_untrusted) and rejected every config.
func TestRestartTrustingNewAlgorithmKeepsServing(t *testing.T) {
	origin := newOrigin(t, "a")
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	dir := t.TempDir()
	sign := func(c *edgeconfig.Config) *edgeconfig.Config {
		if err := edgeconfig.Sign(c, priv); err != nil {
			t.Fatal(err)
		}
		return c
	}
	lkg := sign(testConfig(t, 5, origin.URL))
	if err := configsync.WriteFile(filepath.Join(dir, lkgFile), lkg); err != nil {
		t.Fatal(err)
	}
	next := sign(testConfig(t, 6, origin.URL)) // the control plane signs with ed25519 only
	reachable := make(chan struct{})
	src := &fakeSource{next: func(ctx context.Context, have configsync.Version) (*edgeconfig.Config, error) {
		select {
		case <-reachable:
		default:
			return nil, errors.New("control plane unreachable")
		}
		if have.Rev >= next.Rev {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return next, nil
	}}
	var logs trustLogBuf
	e := newTestEdge(t, Options{Source: src, StateDir: dir, TrustedKeys: trustBoth(t, pub), Listeners: Listeners{HTTP: listen(t)},
		Logger: slog.New(slog.NewTextHandler(&logs, nil))})
	runEdge(t, e)
	waitFor(t, 5*time.Second, "the LKG served with the control plane unreachable", e.Ready)
	st := e.Status()
	unsigned := AlarmSigAlgUnsignedPrefix + edgeconfig.AlgTestHMAC
	if st.Applied.Rev != lkg.Rev || slices.Contains(st.Alarms, AlarmLKGUntrusted) || !slices.Contains(st.Alarms, unsigned) {
		t.Fatalf("restarted trusting a new algorithm: %+v; want rev %d served, no lkg_untrusted, %s", st, lkg.Rev, unsigned)
	}

	close(reachable)
	waitFor(t, 5*time.Second, "the control plane's ed25519-only config applied", func() bool { return e.Status().Applied.Rev == next.Rev })
	st = e.Status()
	if st.Rejected != nil || !slices.Contains(st.Alarms, unsigned) {
		t.Fatalf("status %+v; want no rejection and %s", st, unsigned)
	}
	// One warn line per change of the verdict (the LKG, then rev 6 alike:
	// one line), naming the algorithm.
	if l := logLines(logs.String(), "level=WARN", "trusted but not yet required; configs are not signed with it", "alg="+edgeconfig.AlgTestHMAC); len(l) != 1 {
		t.Fatalf("%d warn lines, want 1:\n%s", len(l), logs.String())
	}
	if l := logLines(logs.String(), "level=INFO", "trusted but not yet required", "alg="+edgeconfig.AlgTestHMAC); len(l) != 1 {
		t.Fatalf("%d start-up info lines, want 1:\n%s", len(l), logs.String())
	}
	var m bytes.Buffer
	if err := e.reg.WritePrometheus(&m); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"edge_sig_algs_unsigned 1\n",
		"edge_sig_algs_requirable 0\n",
		`edge_config_sig_unverified_total{alg="` + edgeconfig.AlgTestHMAC + `",reason="unsigned"} 2`,
	} {
		if !strings.Contains(m.String(), want) {
			t.Errorf("metrics lack %q:\n%s", want, m.String())
		}
	}
}

// The sig_alg alarms tell when an algorithm that is trusted but not
// required can be required: only once the live config AND the last good
// one (the last-known-good file) carry its valid signature. An invalid
// signature of it is ignored (the config is accepted on its required
// signatures), counted and logged; a required algorithm has no such
// alarm.
func TestSigAlgAlarms(t *testing.T) {
	origin := newOrigin(t, "a")
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	clock := newClock()
	var logs trustLogBuf
	e := newTestEdge(t, Options{Now: clock.Now, StateDir: t.TempDir(), TrustedKeys: trustBoth(t, pub), Logger: slog.New(slog.NewTextHandler(&logs, nil))})
	sign := func(rev uint64, dual bool) *edgeconfig.Config {
		c := testConfig(t, rev, origin.URL)
		if err := edgeconfig.Sign(c, priv); err != nil {
			t.Fatal(err)
		}
		if dual {
			dualSign(t, c)
		}
		return c
	}
	unsigned := AlarmSigAlgUnsignedPrefix + edgeconfig.AlgTestHMAC
	requirable := AlarmSigAlgRequirablePrefix + edgeconfig.AlgTestHMAC
	sigAlarms := func() []string {
		var out []string
		for _, a := range e.Status().Alarms {
			if strings.HasPrefix(a, "sig_alg_") {
				out = append(out, a)
			}
		}
		return out
	}
	if got := sigAlarms(); got != nil {
		t.Fatalf("before any config: %v", got)
	}
	mustLoad(t, e, sign(1, false))
	markGood(t, e, clock) // rev 1 (ed25519 only) is the last-known-good file
	if got := sigAlarms(); !slices.Equal(got, []string{unsigned}) {
		t.Fatalf("ed25519-only config: %v", got)
	}
	mustLoad(t, e, sign(2, true))
	if got := sigAlarms(); !slices.Equal(got, []string{unsigned}) {
		t.Fatalf("dual-signed live config, ed25519-only last-known-good: %v (requiring now would refuse the LKG at a restart)", got)
	}
	if u, r := e.optionalAlgStates(); u != 1 || r != 0 {
		t.Fatalf("metrics: unsigned %d, requirable %d", u, r)
	}
	markGood(t, e, clock)
	if got := sigAlarms(); !slices.Equal(got, []string{requirable}) {
		t.Fatalf("dual-signed live and last-known-good configs: %v", got)
	}
	if u, r := e.optionalAlgStates(); u != 0 || r != 1 {
		t.Fatalf("metrics: unsigned %d, requirable %d", u, r)
	}
	if l := logLines(logs.String(), "level=INFO", "configs are signed with it", "alg="+edgeconfig.AlgTestHMAC, "rev=2"); len(l) != 1 {
		t.Fatalf("no info line when configs became signed:\n%s", logs.String())
	}

	// An invalid test-alg signature: accepted, not requirable, logged.
	bad := sign(3, true)
	bad.Signatures[1].Sig = bad.Signatures[0].Sig
	mustLoad(t, e, bad)
	if got := sigAlarms(); !slices.Equal(got, []string{unsigned}) {
		t.Fatalf("invalid test-alg signature: %v", got)
	}
	if l := logLines(logs.String(), "level=WARN", "does not verify and was ignored", "alg="+edgeconfig.AlgTestHMAC, "rev=3"); len(l) != 1 {
		t.Fatalf("no warn line for the invalid signature:\n%s", logs.String())
	}
	var m bytes.Buffer
	if err := e.reg.WritePrometheus(&m); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`edge_config_sig_unverified_total{alg="` + edgeconfig.AlgTestHMAC + `",reason="unsigned"} 1`,
		`edge_config_sig_unverified_total{alg="` + edgeconfig.AlgTestHMAC + `",reason="invalid"} 1`,
	} {
		if !strings.Contains(m.String(), want) {
			t.Errorf("metrics lack %q:\n%s", want, m.String())
		}
	}

	// Required: no sig_alg alarm, whatever the configs carry.
	req := newTestEdge(t, Options{TrustedKeys: trustBoth(t, pub), RequiredSigAlgs: bothAlgs})
	mustLoad(t, req, sign(1, true))
	if alarms := req.Status().Alarms; slices.ContainsFunc(alarms, func(a string) bool { return strings.HasPrefix(a, "sig_alg_") }) {
		t.Fatalf("required algorithm: %v", alarms)
	}
	// Without a state directory the last good config is not persisted:
	// the live config alone decides.
	mem := newTestEdge(t, Options{TrustedKeys: trustBoth(t, pub)})
	mustLoad(t, mem, sign(1, true))
	if alarms := mem.Status().Alarms; !slices.Contains(alarms, requirable) {
		t.Fatalf("no state directory, dual-signed config: %v", alarms)
	}
}

// Downgrade protection holds once an algorithm is required: a config
// without its valid signature is rejected although every other trusted
// algorithm signed it; dual-signed it is accepted.
func TestRequiredAlgorithmNoDowngrade(t *testing.T) {
	origin := newOrigin(t, "a")
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	e := newTestEdge(t, Options{TrustedKeys: trustBoth(t, pub), RequiredSigAlgs: bothAlgs})
	signed := testConfig(t, 1, origin.URL)
	if err := edgeconfig.Sign(signed, priv); err != nil {
		t.Fatal(err)
	}
	dual := dualSign(t, testConfig(t, 2, origin.URL))
	if err := edgeconfig.Sign(dual, priv); err != nil {
		t.Fatal(err)
	}
	stripped := *dual
	stripped.Rev = 3
	stripped.Signatures = nil
	if err := edgeconfig.Sign(&stripped, priv); err != nil {
		t.Fatal(err)
	}
	if err := e.Load(signed); !errors.Is(err, edgeconfig.ErrUnsigned) {
		t.Fatalf("ed25519 only: %v", err)
	}
	mustLoad(t, e, dual)
	if err := e.Load(&stripped); !errors.Is(err, edgeconfig.ErrUnsigned) || e.Status().Applied.Rev != 2 {
		t.Fatalf("test-alg signature stripped: %v, applied %d", err, e.Status().Applied.Rev)
	}

	// Review finding trust-split-1: requiring only the new algorithm while
	// an ed25519 key is trusted keeps ed25519 required, so a config signed
	// with the new algorithm alone (its ed25519 signature stripped) is
	// rejected, and so is one whose ed25519 signature does not verify.
	newOnly := newTestEdge(t, Options{TrustedKeys: trustBoth(t, pub), RequiredSigAlgs: []string{edgeconfig.AlgTestHMAC}})
	if !slices.Equal(newOnly.trust.policy.Required, bothAlgs) || len(newOnly.trust.optional) != 0 {
		t.Fatalf("only the new algorithm named: required %v, optional %v; want ed25519 kept", newOnly.trust.policy.Required, newOnly.trust.optional)
	}
	edStripped := dualSign(t, testConfig(t, 4, origin.URL))
	if err := newOnly.Load(edStripped); !errors.Is(err, edgeconfig.ErrUnsigned) || !strings.Contains(err.Error(), "for ed25519") {
		t.Fatalf("ed25519 signature stripped: %v", err)
	}
	badEd := dualSign(t, testConfig(t, 5, origin.URL))
	badEd.Signatures = append(badEd.Signatures, edgeconfig.Signature{KeyID: edgeconfig.KeyID(pub), Alg: edgeconfig.AlgEd25519, Sig: dual.Signatures[0].Sig})
	if err := newOnly.Load(badEd); err == nil || !strings.Contains(err.Error(), "invalid signature by trusted key "+edgeconfig.KeyID(pub)) {
		t.Fatalf("invalid ed25519 signature: %v", err)
	}
	mustLoad(t, newOnly, dual)
}

// Review finding trust-split-2: sig_alg_requirable describes the config
// the last-known-good FILE holds, not the last good generation in memory.
// When the LKG write of a dual-signed config fails (lkg_write_failed),
// the file still holds the older ed25519-only config, so the alarm stays
// sig_alg_unsigned: an edge restarted requiring the algorithm would
// refuse that file (lkg_untrusted) and serve nothing until its source
// answers. Once a dual-signed config is written, it is requirable.
func TestSigAlgRequirableFollowsLKGFile(t *testing.T) {
	origin := newOrigin(t, "a")
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	clock := newClock()
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	sign := func(rev uint64, dual bool) *edgeconfig.Config {
		c := testConfig(t, rev, origin.URL)
		if err := edgeconfig.Sign(c, priv); err != nil {
			t.Fatal(err)
		}
		if dual {
			dualSign(t, c)
		}
		return c
	}
	if err := configsync.WriteFile(filepath.Join(dir, lkgFile), sign(5, false)); err != nil {
		t.Fatal(err)
	}
	unsigned := AlarmSigAlgUnsignedPrefix + edgeconfig.AlgTestHMAC
	requirable := AlarmSigAlgRequirablePrefix + edgeconfig.AlgTestHMAC
	e := newTestEdge(t, Options{Now: clock.Now, StateDir: dir, TrustedKeys: trustBoth(t, pub)})
	if _, ok := e.loadLKG(); !ok {
		t.Fatal("the ed25519-only LKG did not load")
	}
	mustLoad(t, e, sign(6, true))
	if alarms := e.Status().Alarms; !slices.Contains(alarms, unsigned) {
		t.Fatalf("dual-signed live config, ed25519-only LKG: %v", alarms)
	}

	// The state directory becomes unwritable (a regular file in its
	// place): rev 6 passes its window, but its LKG write fails.
	moved := dir + ".moved"
	if err := os.Rename(dir, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	markGood(t, e, clock)
	alarms := e.Status().Alarms
	if !slices.Contains(alarms, AlarmLKGWriteFailed) || !slices.Contains(alarms, unsigned) || slices.Contains(alarms, requirable) {
		t.Fatalf("after the failed LKG write: alarms %v; want %s and %s (the file still holds rev 5, ed25519 only)", alarms, AlarmLKGWriteFailed, unsigned)
	}
	if u, r := e.optionalAlgStates(); u != 1 || r != 0 {
		t.Fatalf("metrics: unsigned %d, requirable %d", u, r)
	}
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(moved, dir); err != nil {
		t.Fatal(err)
	}
	// What acting on a requirable alarm then would have cost: an edge
	// restarted requiring the algorithm refuses the file.
	restarted := newTestEdge(t, Options{StateDir: dir, TrustedKeys: trustBoth(t, pub), RequiredSigAlgs: bothAlgs})
	if _, ok := restarted.loadLKG(); ok || !slices.Contains(restarted.Status().Alarms, AlarmLKGUntrusted) {
		t.Fatalf("restarted requiring the algorithm: LKG loaded %v, alarms %v", ok, restarted.Status().Alarms)
	}

	// The directory is writable again: the next dual-signed config written
	// as LKG makes the algorithm requirable, and the file then holds it.
	mustLoad(t, e, sign(7, true))
	markGood(t, e, clock)
	if alarms := e.Status().Alarms; slices.Contains(alarms, AlarmLKGWriteFailed) || !slices.Contains(alarms, requirable) {
		t.Fatalf("after a dual-signed LKG write: %v", alarms)
	}
	again := newTestEdge(t, Options{StateDir: dir, TrustedKeys: trustBoth(t, pub), RequiredSigAlgs: bothAlgs})
	if v, ok := again.loadLKG(); !ok || v.Rev != 7 {
		t.Fatalf("restarted requiring the algorithm after the write: LKG loaded %v (rev %d), alarms %v", ok, v.Rev, again.Status().Alarms)
	}
}

// Requiring an algorithm without a trusted key of it is a start error
// (also when its key was removed from the trust set while it is
// required), and so is the default requirement (ed25519) without an
// ed25519 key; an unregistered algorithm cannot be required.
func TestRequiredSigAlgsStartErrors(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	testOnly := edgeconfig.Keys{}
	if _, err := testOnly.Add(edgeconfig.AlgTestHMAC, testAlgKey); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		keys     edgeconfig.Keys
		required []string
		want     string
	}{
		{"required, its key removed", edgeconfig.NewKeys(pub), bothAlgs, "algorithm test-hmac-sha256 is required, but no test-hmac-sha256 key is trusted"},
		{"required without any trusted key", nil, []string{edgeconfig.AlgEd25519}, "is required, but no key is trusted"},
		{"default without an ed25519 key", testOnly, nil, "required by default, but no ed25519 key is trusted"},
		{"unregistered", trustBoth(t, pub), []string{"ml-dsa-99"}, "unsupported signature algorithm"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := New(Options{EdgeID: "e", Source: &fakeSource{}, Logger: quietLogger(), TrustedKeys: tc.keys, RequiredSigAlgs: tc.required})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("New = %v, want an error containing %q", err, tc.want)
			}
		})
	}
	e := newTestEdge(t, Options{TrustedKeys: testOnly, RequiredSigAlgs: []string{edgeconfig.AlgTestHMAC}})
	if !slices.Equal(e.trust.policy.Required, []string{edgeconfig.AlgTestHMAC}) {
		t.Fatalf("required %v", e.trust.policy.Required)
	}
}

// GOAL 2 (PD-sig-trust-1): a last-known-good file that exists but cannot
// be read back intact (its digest does not match: tampered or corrupted;
// truncated; garbage; a newer schema) raises lkg_corrupt with an error
// line naming the file and the cause, is not served and is not reported
// as a rejected config. The next last-known-good file written clears it.
// A missing file, or one that fails verification, does not raise it.
func TestLKGCorruptAlarm(t *testing.T) {
	origin := newOrigin(t, "a")
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	signed := testConfig(t, 5, origin.URL)
	if err := edgeconfig.Sign(signed, priv); err != nil {
		t.Fatal(err)
	}
	var enc bytes.Buffer
	if err := edgeconfig.Encode(&enc, signed); err != nil {
		t.Fatal(err)
	}
	name := signed.Zones[0].Name
	tampered := bytes.Replace(enc.Bytes(), []byte(`"`+name+`"`), []byte(`"`+strings.Repeat("x", len(name))+`"`), 1)
	if bytes.Equal(tampered, enc.Bytes()) {
		t.Fatal("nothing tampered")
	}
	newer := bytes.Replace(enc.Bytes(), fmt.Appendf(nil, `"schema":%d`, edgeconfig.SchemaVersion), []byte(`"schema":99`), 1)
	if bytes.Equal(newer, enc.Bytes()) {
		t.Fatal("schema not replaced")
	}
	for _, tc := range []struct {
		name  string
		data  []byte // nil: no file
		want  bool
		cause string
	}{
		{"digest mismatch (tampered)", tampered, true, "its content does not match its digest: tampered with, corrupted on disk, or written again by another program (a config with settings this edge does not know must be copied unchanged)"},
		{"truncated", enc.Bytes()[:enc.Len()/2], true, "not a valid config encoding"},
		{"garbage", []byte("\x00\x01garbage"), true, "not a valid config encoding"},
		{"newer schema", newer, true, "schema this build does not support"},
		{"missing", nil, false, ""},
		{"intact but untrusted", enc.Bytes(), false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, lkgFile)
			if tc.data != nil {
				if err := os.WriteFile(path, tc.data, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			keys := edgeconfig.NewKeys(pub)
			if tc.name == "intact but untrusted" {
				other, _, _ := ed25519.GenerateKey(rand.Reader)
				keys = edgeconfig.NewKeys(other)
			}
			var logs trustLogBuf
			clock := newClock()
			e := newTestEdge(t, Options{Now: clock.Now, StateDir: dir, TrustedKeys: keys, Logger: slog.New(slog.NewTextHandler(&logs, nil))})
			if _, ok := e.loadLKG(); ok {
				t.Fatal("the LKG loaded")
			}
			st := e.Status()
			if got := slices.Contains(st.Alarms, AlarmLKGCorrupt); got != tc.want {
				t.Fatalf("alarms %v, want lkg_corrupt %v", st.Alarms, tc.want)
			}
			if e.live.Load() != nil || st.Rejected != nil || st.Error != "" {
				t.Fatalf("a corrupt LKG was served or reported as a rejected config: %+v", st)
			}
			if !tc.want {
				return
			}
			if l := logLines(logs.String(), "level=ERROR", "alarm="+AlarmLKGCorrupt, "path="+path, tc.cause); len(l) != 1 {
				t.Fatalf("no error line naming lkg_corrupt, %s and %q:\n%s", path, tc.cause, logs.String())
			}
			// A config from the source is served; the alarm holds until a
			// new last-known-good file replaces the corrupt one.
			next := testConfig(t, 6, origin.URL)
			if err := edgeconfig.Sign(next, priv); err != nil {
				t.Fatal(err)
			}
			mustLoad(t, e, next)
			if !slices.Contains(e.Status().Alarms, AlarmLKGCorrupt) {
				t.Fatal("lkg_corrupt cleared before the file was replaced")
			}
			markGood(t, e, clock)
			if alarms := e.Status().Alarms; slices.Contains(alarms, AlarmLKGCorrupt) {
				t.Fatalf("lkg_corrupt not cleared by a new last-known-good file: %v", alarms)
			}
			if got, err := configsync.ReadFile(path); err != nil || got.Rev != next.Rev {
				t.Fatalf("LKG file after the write: %v, %v", got, err)
			}
		})
	}
}
