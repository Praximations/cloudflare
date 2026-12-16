package edge

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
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
	// A trust set tightened to a second algorithm before the control
	// plane signed with it (the migration order reversed).
	tightened := edgeconfig.NewKeys(pub)
	tightened["0b0b0b0b0b0b0b0b"] = edgeconfig.TrustedKey{Alg: "second-alg", Pub: []byte("k")}

	for _, tc := range []struct {
		name string
		keys edgeconfig.Keys
		lkg  func() *edgeconfig.Config
		want bool
	}{
		{"signed by an untrusted key", trusted, func() *edgeconfig.Config { return sign(testConfig(t, 5, origin.URL), otherPriv) }, true},
		{"unsigned", trusted, func() *edgeconfig.Config { return testConfig(t, 5, origin.URL) }, true},
		{"missing a trusted algorithm", tightened, func() *edgeconfig.Config { return sign(testConfig(t, 5, origin.URL), priv) }, true},
		{"invalid signature by a trusted key", trusted, func() *edgeconfig.Config {
			c := sign(testConfig(t, 5, origin.URL), priv)
			c.Rev = 6 // relabelled
			return c
		}, true},
		{"empty digest", trusted, func() *edgeconfig.Config {
			c := sign(testConfig(t, 5, origin.URL), priv)
			c.Digest = "" // Decode checks a digest only when one is present
			return c
		}, true},
		{"does not build", trusted, func() *edgeconfig.Config {
			return sign(testConfig(t, 5, origin.URL, func(c *edgeconfig.Config) { c.Pools = append(c.Pools, c.Pools[0]) }), priv)
		}, false},
		{"verification disabled", nil, func() *edgeconfig.Config {
			return testConfig(t, 5, origin.URL, func(c *edgeconfig.Config) { c.Pools = append(c.Pools, c.Pools[0]) })
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeRaw(t, filepath.Join(dir, lkgFile), tc.lkg())
			e := newTestEdge(t, Options{StateDir: dir, TrustedKeys: tc.keys})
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
			if tc.name == "missing a trusted algorithm" {
				return // nothing this build can sign satisfies that trust set
			}
			mustLoad(t, e, sign(testConfig(t, 7, origin.URL), priv))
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

// A config from the source that lacks the signature of one trusted
// algorithm is rejected and reported, naming the algorithm; the edge keeps
// what it runs (here: nothing).
func TestConfigMissingTrustedAlgorithmRejected(t *testing.T) {
	origin := newOrigin(t, "a")
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	keys := edgeconfig.NewKeys(pub)
	keys["0b0b0b0b0b0b0b0b"] = edgeconfig.TrustedKey{Alg: "second-alg", Pub: []byte("k")}
	e := newTestEdge(t, Options{TrustedKeys: keys})
	cfg := testConfig(t, 3, origin.URL)
	if err := edgeconfig.Sign(cfg, priv); err != nil {
		t.Fatal(err)
	}
	err := e.Load(cfg)
	if !errors.Is(err, edgeconfig.ErrUnsigned) {
		t.Fatalf("Load = %v, want ErrUnsigned", err)
	}
	st := e.Status()
	if st.Rejected == nil || st.Rejected.Rev != 3 || st.Error != err.Error() || e.live.Load() != nil {
		t.Fatalf("status %+v after a config missing the second algorithm", st)
	}
	if slices.Contains(st.Alarms, AlarmLKGUntrusted) {
		t.Fatal("a rejected source config raised lkg_untrusted")
	}
}

// The migration order reversed: a new algorithm trusted before the
// control plane signs with it. Trust files are read at start only, so the
// tightened trust set takes effect at a restart, and the restarted edge
// serves nothing (there is no config of the previous run to fail static
// on): its LKG fails verification (lkg_untrusted, not ready) and the
// source's config, though reachable, is rejected and reported, naming the
// missing algorithm. Restarted with the previous trust set it serves its
// LKG at once. (The preflight that catches this before a restart is
// cmd/platform's TestCheckConfigPreflightOnLKG.)
func TestRestartWithTightenedTrustSetServesNothing(t *testing.T) {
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
	tightened := edgeconfig.NewKeys(pub)
	tightened["0b0b0b0b0b0b0b0b"] = edgeconfig.TrustedKey{Alg: "second-alg", Pub: []byte("k")}

	e := newTestEdge(t, Options{Source: src, StateDir: dir, TrustedKeys: tightened, Listeners: Listeners{HTTP: listen(t)}})
	stop := runEdge(t, e)
	waitFor(t, 5*time.Second, "the source's config reported rejected", func() bool {
		r, ok := src.lastReport()
		return ok && r.Rejected != nil && r.Rejected.Rev == next.Rev
	})
	st := e.Status()
	if e.Ready() || st.Applied.Rev != 0 || !slices.Contains(st.Alarms, AlarmLKGUntrusted) ||
		st.Rejected == nil || st.Rejected.Rev != next.Rev || !strings.Contains(st.Error, "second-alg") {
		t.Fatalf("restarted with a tightened trust set: ready %v, status %+v; want not ready, nothing applied, lkg_untrusted, rev %d rejected naming second-alg",
			e.Ready(), st, next.Rev)
	}
	if err := stop(); err != nil {
		t.Fatal(err)
	}

	// Rolled back to the previous trust file: the LKG is served at once.
	back := newTestEdge(t, Options{StateDir: dir, TrustedKeys: edgeconfig.NewKeys(pub), Listeners: Listeners{HTTP: listen(t)}})
	runEdge(t, back)
	waitFor(t, 5*time.Second, "the LKG served", back.Ready)
	if st := back.Status(); st.Applied.Rev != lkg.Rev || slices.Contains(st.Alarms, AlarmLKGUntrusted) {
		t.Fatalf("restarted with the previous trust set: %+v, want rev %d and no lkg_untrusted", st, lkg.Rev)
	}
}

// The lkg_untrusted warning names the file and, when a trusted algorithm
// lacks a valid signature (trust tightened before the control plane
// signed), how to recover and the check-config preflight; not for a
// tampered signature, which is no migration mistake.
func TestLKGUntrustedWarningHint(t *testing.T) {
	origin := newOrigin(t, "a")
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	tightened := edgeconfig.NewKeys(pub)
	tightened["0b0b0b0b0b0b0b0b"] = edgeconfig.TrustedKey{Alg: "second-alg", Pub: []byte("k")}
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
		name string
		keys edgeconfig.Keys
		lkg  *edgeconfig.Config
		hint bool
	}{
		{"new algorithm trusted first", tightened, signed(priv, nil), true},
		{"new key trusted, old one removed, first", edgeconfig.NewKeys(pub), signed(otherPriv, nil), true},
		{"invalid signature by a trusted key", edgeconfig.NewKeys(pub), signed(priv, func(c *edgeconfig.Config) { c.Rev = 6 }), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, lkgFile)
			writeRaw(t, path, tc.lkg)
			var logs bytes.Buffer
			e := newTestEdge(t, Options{StateDir: dir, TrustedKeys: tc.keys, Logger: slog.New(slog.NewTextHandler(&logs, nil))})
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
