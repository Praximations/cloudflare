package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// check-config names the settings of the file that this build does not
// know, says whether an edge ignores them or nobody reads them, and names
// what zones need and this build lacks. None of it fails the check.
func TestCheckConfigSettingsOfAnotherBuild(t *testing.T) {
	cfg, err := configsync.ReadFile(publishedConfig(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	encode := func(c edgeconfig.Config) string {
		var b bytes.Buffer
		if err := edgeconfig.Encode(&b, &c); err != nil {
			t.Fatal(err)
		}
		return strings.TrimSuffix(b.String(), "\n")
	}
	add := func(s, member string) string {
		out := strings.Replace(s, `"ssl_mode":`, member+`,"ssl_mode":`, 1)
		if out == s {
			t.Fatal("no ssl_mode in the config")
		}
		return out
	}
	const early = `"x_test_setting":true`
	bare, later := *cfg, *cfg
	bare.Rev, bare.Digest, bare.Generated, bare.Signatures = 0, "", time.Time{}, nil
	sum := sha256.Sum256([]byte(add(encode(bare), early)))
	later.Digest = hex.EncodeToString(sum[:])
	undigested := *cfg
	undigested.Digest = ""
	needs := *cfg
	needs.Zones = slices.Clone(cfg.Zones)
	needs.Zones[0].Requires = []string{"x-test-need"}
	needs.Digest = edgeconfig.ComputeDigest(&needs)

	type report struct {
		OK       bool                `json:"ok"`
		Warnings map[string][]string `json:"warnings"`
		Ignored  []string            `json:"ignored_settings"`
		Dropped  []string            `json:"dropped_settings"`
		Unmet    []string            `json:"unmet_requirements"`
	}
	dir := t.TempDir()
	for _, tc := range []struct {
		name    string
		content string
		want    report // OK, and Warnings under want's key only
	}{
		{"nothing unknown", encode(*cfg), report{}},
		{"covered by the digest", add(encode(later), early), report{
			Ignored:  []string{"zones[].settings.x_test_setting"},
			Warnings: map[string][]string{"config": {"settings this edge does not know, which it ignores (a newer control plane wrote them): zones[].settings.x_test_setting"}},
		}},
		{"typing mistake", add(encode(*cfg), `"ssl_mdoe":"strict"`), report{
			Dropped:  []string{"zones[].settings.ssl_mdoe"},
			Warnings: map[string][]string{"config": {"settings this edge does not know and no digest covers, which are dropped (a typing mistake, or added to the file later): zones[].settings.ssl_mdoe"}},
		}},
		{"file without a digest", add(encode(undigested), early), report{
			Dropped:  []string{"zones[].settings.x_test_setting"},
			Warnings: map[string][]string{"config": {"settings this edge does not know and no digest covers, which are dropped (a typing mistake, or added to the file later): zones[].settings.x_test_setting"}},
		}},
		{"unmet requirement", encode(needs), report{
			Unmet:    []string{"x-test-need"},
			Warnings: map[string][]string{"proxy": {`zone check.test needs "x-test-need", which this edge does not have: its requests are answered 503 edge_too_old; upgrade this edge`}},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := runCmd("check-config", "-config-file", writeFile(t, filepath.Join(dir, "config.json"), tc.content, 0o600))
			var got report
			if err := json.Unmarshal([]byte(stdout), &got); err != nil {
				t.Fatalf("%v\n%s", err, stdout)
			}
			if code != exitOK || !got.OK {
				t.Fatalf("exit %d\n%s%s", code, stdout, stderr)
			}
			if !slices.Equal(got.Ignored, tc.want.Ignored) || !slices.Equal(got.Dropped, tc.want.Dropped) || !slices.Equal(got.Unmet, tc.want.Unmet) {
				t.Fatalf("report %+v, want %+v", got, tc.want)
			}
			for _, k := range []string{"config", "proxy"} {
				if !slices.Equal(got.Warnings[k], tc.want.Warnings[k]) {
					t.Fatalf("%s warnings %q, want %q", k, got.Warnings[k], tc.want.Warnings[k])
				}
			}
			for key, l := range map[string][]string{"ignored_settings": tc.want.Ignored, "dropped_settings": tc.want.Dropped, "unmet_requirements": tc.want.Unmet} {
				if strings.Contains(stdout, `"`+key+`"`) != (len(l) > 0) {
					t.Fatalf("%s in the output, want %q:\n%s", key, l, stdout)
				}
			}
		})
	}
}
