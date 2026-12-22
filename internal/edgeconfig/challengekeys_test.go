package edgeconfig

import (
	"errors"
	"strings"
	"testing"
)

const (
	testKeyA = "q83vASNFZ4mrze8BI0VniavN7wEjRWeJq83vASNFZ4k=" // 32 bytes, std base64
	testKeyB = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
)

func TestChallengeAcceptRoundTrip(t *testing.T) {
	b := &BotConfig{Version: "1"}
	if got, err := b.ChallengeAccept(); got != nil || err != nil {
		t.Fatalf("no extension: %v, %v", got, err)
	}
	if err := b.SetChallengeAccept([]string{testKeyA}); err != nil {
		t.Fatal(err)
	}
	want := "1\nchallenge-keys/1 {\"accept\":[\"" + testKeyA + "\"]}"
	if b.Version != want {
		t.Fatalf("Version = %q, want %q", b.Version, want)
	}
	if b.VersionName() != "1" {
		t.Errorf("VersionName = %q", b.VersionName())
	}
	got, err := b.ChallengeAccept()
	if err != nil || len(got) != 1 || got[0] != testKeyA {
		t.Fatalf("ChallengeAccept = %v, %v", got, err)
	}
	// Replacing keeps one extension line.
	if err := b.SetChallengeAccept([]string{testKeyB}); err != nil {
		t.Fatal(err)
	}
	if strings.Count(b.Version, "\n") != 1 || !strings.Contains(b.Version, testKeyB) || strings.Contains(b.Version, testKeyA) {
		t.Fatalf("replaced Version = %q", b.Version)
	}
	// Clearing restores the version byte for byte.
	if err := b.SetChallengeAccept(nil); err != nil {
		t.Fatal(err)
	}
	if b.Version != "1" {
		t.Fatalf("cleared Version = %q", b.Version)
	}
	var nilBot *BotConfig
	if nilBot.VersionName() != "" {
		t.Error("nil VersionName")
	}
	if got, err := nilBot.ChallengeAccept(); got != nil || err != nil {
		t.Errorf("nil ChallengeAccept = %v, %v", got, err)
	}
	if err := nilBot.SetChallengeAccept([]string{testKeyA}); err == nil {
		t.Error("SetChallengeAccept on a nil BotConfig must fail: the keys would be lost silently")
	}
}

// Extension lines of other names are ignored and kept: a later extension
// never disturbs the challenge keys (and the reverse).
func TestChallengeAcceptOtherExtensions(t *testing.T) {
	b := &BotConfig{Version: "1\nfuture/1 {}\nchallenge-keys/1 {\"accept\":[\"" + testKeyA + "\"]}\nlater/7 whatever\nnoversion"}
	got, err := b.ChallengeAccept()
	if err != nil || len(got) != 1 || got[0] != testKeyA {
		t.Fatalf("ChallengeAccept = %v, %v", got, err)
	}
	if b.VersionName() != "1" {
		t.Errorf("VersionName = %q", b.VersionName())
	}
	if err := b.SetChallengeAccept(nil); err != nil {
		t.Fatal(err)
	}
	if b.Version != "1\nfuture/1 {}\nlater/7 whatever\nnoversion" {
		t.Fatalf("other lines not kept verbatim: %q", b.Version)
	}
	name, exts := ParseExtLines(b.Version)
	if name != "1" || len(exts) != 3 || exts[0].Name != "future" || exts[0].Major != 1 || exts[1].Major != 7 ||
		exts[1].Body != "whatever" || exts[2].Name != "noversion" || exts[2].Major != -1 {
		t.Fatalf("ParseExtLines = %q %+v", name, exts)
	}
}

func TestChallengeAcceptErrors(t *testing.T) {
	long := `{"accept":["` + strings.Repeat("A", 1100) + `"]}`
	cases := []struct {
		version string
		want    error
	}{
		{"1\nchallenge-keys/2 {\"accept\":[\"" + testKeyA + "\"]}", ErrChallengeKeysVersion},
		{"1\nchallenge-keys {\"accept\":[\"" + testKeyA + "\"]}", ErrChallengeKeysVersion},
		{"1\nchallenge-keys/x {\"accept\":[\"" + testKeyA + "\"]}", ErrChallengeKeysVersion},
		{"1\nchallenge-keys/1 {\"accept\":[\"" + testKeyA + "\"", ErrChallengeKeysSyntax},
		{"1\nchallenge-keys/1 ", ErrChallengeKeysSyntax},
		{"1\nchallenge-keys/1 {\"accept\":[\"\"]}", ErrChallengeKeysSyntax},
		{"1\nchallenge-keys/1 {\"accept\":\"" + testKeyA + "\"}", ErrChallengeKeysSyntax},
		{"1\nchallenge-keys/1 {\"accept\":[\"" + testKeyA + "\",\"" + testKeyB + "\"]}", ErrChallengeKeysTooMany},
		{"1\nchallenge-keys/1 " + long, ErrChallengeKeysTooLong},
		{"1\nchallenge-keys/1 {\"accept\":[\"" + testKeyA + "\"]}\nchallenge-keys/1 {\"accept\":[\"" + testKeyB + "\"]}", ErrChallengeKeysSyntax},
	}
	for _, c := range cases {
		b := &BotConfig{Version: c.version}
		got, err := b.ChallengeAccept()
		if !errors.Is(err, c.want) || got != nil {
			t.Errorf("%q: %v, %v; want %v", c.version, got, err, c.want)
			continue
		}
		// The error text never carries the value (key material).
		for _, k := range []string{testKeyA, testKeyB, "AAAA"} {
			if strings.Contains(err.Error(), k) {
				t.Errorf("error %q carries input", err)
			}
		}
	}
	b := &BotConfig{Version: "1"}
	for _, keys := range [][]string{{testKeyA, testKeyB}, {""}, {strings.Repeat("A", 1100)}} {
		if err := b.SetChallengeAccept(keys); err == nil {
			t.Errorf("SetChallengeAccept(%d keys) accepted", len(keys))
		}
		if b.Version != "1" {
			t.Fatalf("a failed SetChallengeAccept changed Version: %q", b.Version)
		}
	}
}

func TestChallengeAcceptIgnoresUnknownMembers(t *testing.T) {
	b := &BotConfig{Version: "1\nchallenge-keys/1 {\"accept\":[\"" + testKeyA + "\"],\"hint\":7,\"more\":{\"x\":[1]}}"}
	got, err := b.ChallengeAccept()
	if err != nil || len(got) != 1 || got[0] != testKeyA {
		t.Fatalf("ChallengeAccept = %v, %v", got, err)
	}
	// An empty accept list is no keys.
	b.Version = "1\nchallenge-keys/1 {\"accept\":[]}"
	if got, err := b.ChallengeAccept(); got != nil || err != nil {
		t.Fatalf("empty accept = %v, %v", got, err)
	}
}

// The extension changes neither ComputeDigest's coverage nor encoding:
// the Version, extension included, is digested.
func TestChallengeAcceptIsDigested(t *testing.T) {
	c := Empty()
	c.Zones = []Zone{{ID: "zn_a", Name: "a.test", Policy: &Policy{ChallengeKey: testKeyB, Bot: &BotConfig{Version: "1"}}}}
	before := ComputeDigest(c)
	if err := c.Zones[0].Policy.Bot.SetChallengeAccept([]string{testKeyA}); err != nil {
		t.Fatal(err)
	}
	if ComputeDigest(c) == before {
		t.Fatal("the extension is not covered by the digest")
	}
}

// Frozen output of 80e418e (the release before rotation support), written
// by its Encode with the accept-key extension in Bot.Version, together with
// the digest 80e418e computed. 80e418e's own Decode and security view
// accepted both with no warning (probe under the package's scratch dir).
// Today's Decode must accept the same bytes, today's ComputeDigest must
// equal 80e418e's digest (so fields added since, all omitempty, keep the
// carrier digest-compatible), and the extension must still read back.
func TestChallengeAcceptFrozenFixture(t *testing.T) {
	// base64std(HMAC-SHA256(secret, "challenge|zn_a")) for the two probe
	// secrets "old-secret" and "new-secret".
	const (
		keyOld = "+moxZp5NUndIzOvTR8fgNnlZaquNQo6TsTL9gO3z0RU="
		keyNew = "odFpdUpEmV1UvkemfDIY+3Q9IoBu2FEtpdhKKapjNRQ="
	)
	for _, tc := range []struct {
		file, digest, sign, accept string
	}{
		{"testdata/challengekeys-accept-80e418e.json", "1b238c59163f100d0d5ef4b7d8e9cb77874d475c03d0527db1f7122e17889dfb", keyOld, keyNew},
		{"testdata/challengekeys-sign-80e418e.json", "b3e97806dd34a931515f2a553939c7def382d263fe6f69250c597fd30df8b8d2", keyNew, keyOld},
	} {
		c := readFixture(t, tc.file)
		if c.Digest != tc.digest {
			t.Fatalf("%s: digest %s, want 80e418e's %s", tc.file, c.Digest, tc.digest)
		}
		if got := ComputeDigest(c); got != tc.digest {
			t.Fatalf("%s: ComputeDigest = %s, want 80e418e's %s", tc.file, got, tc.digest)
		}
		if len(c.Zones) != 1 || c.Zones[0].Policy == nil || c.Zones[0].Policy.Bot == nil {
			t.Fatalf("%s: unexpected shape", tc.file)
		}
		p := c.Zones[0].Policy
		if p.ChallengeKey != tc.sign {
			t.Fatalf("%s: challenge_key %q, want %q", tc.file, p.ChallengeKey, tc.sign)
		}
		if p.Bot.VersionName() != "1" {
			t.Fatalf("%s: VersionName %q", tc.file, p.Bot.VersionName())
		}
		acc, err := p.Bot.ChallengeAccept()
		if err != nil || len(acc) != 1 || acc[0] != tc.accept {
			t.Fatalf("%s: ChallengeAccept = %q, %v; want [%q]", tc.file, acc, err, tc.accept)
		}
	}
}
