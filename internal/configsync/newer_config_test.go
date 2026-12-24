package configsync

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// newerConfig returns c as this build decodes it when a later build wrote
// it with a setting this build does not know, covered by the digest.
func newerConfig(t *testing.T, c *edgeconfig.Config) *edgeconfig.Config {
	t.Helper()
	bare := *c
	bare.Rev, bare.Digest, bare.Generated, bare.Signatures = 0, "", time.Time{}, nil
	sum := sha256.Sum256([]byte(strings.TrimSuffix(laterEncoding(t, bare), "\n")))
	full := *c
	full.Digest = hex.EncodeToString(sum[:])
	out, err := edgeconfig.Decode(strings.NewReader(laterEncoding(t, full)))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(out.IgnoredSettings(), laterPaths) {
		t.Fatalf("ignored settings %q", out.IgnoredSettings())
	}
	return out
}

// laterEncoding is the encoding of c with a setting of a later build.
func laterEncoding(t *testing.T, c edgeconfig.Config) string {
	t.Helper()
	return strings.Replace(encoding(t, &c), `"ssl_mode":`, `"x_test_setting":true,"ssl_mode":`, 1)
}

var laterPaths = []string{"zones[].settings.x_test_setting"}

func encoding(t *testing.T, c *edgeconfig.Config) string {
	t.Helper()
	var b bytes.Buffer
	if err := edgeconfig.Encode(&b, c); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// Every way a config of a later build travels hands on the settings this
// build does not know, with a digest and signatures that verify: the
// control plane decoded it, published it under another revision, and an
// edge polls it, keeps it in a file or gets it in process.
func TestNewerConfigTravelsWhole(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	known := testConfig("e1", 7, "a")
	cfg := *newerConfig(t, known)
	cfg.Rev, cfg.Signatures = 9, nil
	if err := edgeconfig.Sign(&cfg, priv); err != nil {
		t.Fatal(err)
	}
	known.Rev, known.Digest, known.Signatures = cfg.Rev, cfg.Digest, cfg.Signatures
	want := laterEncoding(t, *known) // what the later build would write
	path := filepath.Join(t.TempDir(), "config.json")
	if err := WriteFile(path, &cfg); err != nil {
		t.Fatal(err)
	}
	h, srv := startHub(t, HubOptions{EdgeToken: testToken}, nil)
	h.Publish(&cfg)

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	src := newTestSource(t, srv, testToken, 20*time.Millisecond)
	for name, next := range map[string]func() (*edgeconfig.Config, error){
		"poll":        func() (*edgeconfig.Config, error) { return src.Next(ctx, Version{}) },
		"file":        func() (*edgeconfig.Config, error) { return ReadFile(path) },
		"file source": func() (*edgeconfig.Config, error) { return NewFileSource(path, time.Hour).Next(ctx, Version{}) },
		"in process":  func() (*edgeconfig.Config, error) { return RoundTrip(h).Next(ctx, Version{}) },
	} {
		got, err := next()
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if err := edgeconfig.Verify(got, edgeconfig.NewKeys(pub)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if Of(got) != Of(&cfg) || encoding(t, got) != want || !slices.Equal(got.IgnoredSettings(), laterPaths) {
			t.Errorf("%s: got %s\nwant %s", name, encoding(t, got), want)
		}
	}
	// The edge has it now: no second download.
	if got, err := src.poll(ctx, Of(&cfg)); got != nil || err != nil {
		t.Fatalf("a poll with the published version: %v, %v", got, err)
	}
}

func TestReadFileUnknown(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	plain, later := testConfig("e1", 1, "a"), newerConfig(t, testConfig("e1", 1, "a"))
	typo := strings.Replace(encoding(t, plain), `"proxied_ttl":`, `"proxied_tll":60,"proxied_ttl":`, 1)
	for _, tc := range []struct {
		name    string
		content string
		unknown []string
		newer   bool
	}{
		{"none", encoding(t, plain), []string{}, false},
		{"covered by the digest", encoding(t, later), laterPaths, true},
		{"not covered", typo, []string{"platform.proxied_tll"}, false},
		{"gzip", string(gzipBytes(t, []byte(encoding(t, later)))), laterPaths, true},
	} {
		writeAtomic(t, path, []byte(tc.content))
		c, unknown, err := ReadFileUnknown(path)
		if err != nil || !slices.Equal(unknown, tc.unknown) || c.NewerContent() != tc.newer || c.Rev != 1 {
			t.Errorf("%s: unknown %q, %v; want %q (newer content %v)", tc.name, unknown, err, tc.unknown, tc.newer)
		}
	}
	writeAtomic(t, path, []byte(strings.Replace(encoding(t, later), `"x_test_setting":true`, `"x_test_setting":false`, 1)))
	if c, _, err := ReadFileUnknown(path); err == nil {
		t.Errorf("an edited setting passed: %+v", c)
	}
}

// A report whose lists of settings are over the limits is cut, never
// refused, on every way in, and the sender's lists stay as they are.
func TestReportedSettingsAreCut(t *testing.T) {
	long := strings.Repeat("é", MaxStatusEntryLen)
	list := func() []string {
		out := make([]string, 3*MaxListedSettings)
		for i := range out {
			out[i] = fmt.Sprint(i) + long
		}
		return out
	}
	h, srv := startHub(t, HubOptions{}, nil)
	src := newTestSource(t, srv, "", 20*time.Millisecond)
	for name, report := range map[string]func(Status) error{
		"hub": func(st Status) error { return h.Report(t.Context(), st) },
		"http": func(st Status) error {
			if err := src.Report(t.Context(), st); err != nil {
				return err
			}
			return src.Flush(t.Context())
		},
		"poll": func(st Status) error {
			resp := rawPoll(t, srv, http.MethodPost, "", pollBody(t, pollRequest{EdgeID: st.EdgeID, Status: &st}))
			if resp.StatusCode != http.StatusNoContent {
				return fmt.Errorf("status %d", resp.StatusCode)
			}
			return nil
		},
	} {
		st := Status{EdgeID: "edge-1", MaxSchema: 3, IgnoredSettings: list(), UnmetRequirements: list(), Cohort: name}
		if err := report(st); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !slices.Equal(st.IgnoredSettings, list()) || !slices.Equal(st.UnmetRequirements, list()) {
			t.Fatalf("%s: the sender's lists changed", name)
		}
		es := h.Edges()
		if len(es) != 1 || es[0].MaxSchema != 3 || es[0].Cohort != name {
			t.Fatalf("%s: edges %+v", name, es)
		}
		for _, got := range [][]string{es[0].IgnoredSettings, es[0].UnmetRequirements} {
			if len(got) != MaxListedSettings {
				t.Fatalf("%s: %d entries, want %d", name, len(got), MaxListedSettings)
			}
			for i, s := range got {
				if len(s) > MaxStatusEntryLen || len(s) < MaxStatusEntryLen-1 || !strings.HasPrefix(fmt.Sprint(i)+long, s) {
					t.Fatalf("%s: entry %d is %d bytes: %q", name, i, len(s), s)
				}
			}
		}
	}
}

// A control plane takes the status of an edge that reports members it does
// not know, and reads one without the newer members.
func TestStatusOfAnotherBuild(t *testing.T) {
	h, srv := startHub(t, HubOptions{}, nil)
	for name, tc := range map[string]struct {
		status string
		schema int
	}{
		"later edge":   {`{"edge_id":"edge-1","max_schema":9,"later_member":{"a":[1]},"cohort":"later"}`, 9},
		"earlier edge": {`{"edge_id":"edge-1","cohort":"earlier"}`, 0},
	} {
		resp := rawPoll(t, srv, http.MethodPost, "", `{"edge_id":"edge-1","later":true,"status":`+tc.status+`}`)
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("%s: status %d", name, resp.StatusCode)
		}
		if es := h.Edges(); len(es) != 1 || es[0].MaxSchema != tc.schema || !strings.HasPrefix(name, es[0].Cohort) || es[0].Cohort == "" {
			t.Fatalf("%s: edges %+v", name, es)
		}
	}
}
