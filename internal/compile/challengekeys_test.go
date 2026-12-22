package compile

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

var testNextSecret = []byte("next-platform-secret-for-tests-3")

// A rotation's accept-only keys: each zone with a Policy carries
// ChallengeKey(accept secret, zone) in its Bot.Version extension, its
// ChallengeKey stays the one derived from Secret, and zones without a
// policy get nothing.
func TestPolicyChallengeAcceptExtension(t *testing.T) {
	in := featuresPolicyInput(t)
	plain, err := Compile(in)
	if err != nil {
		t.Fatal(err)
	}
	in = featuresPolicyInput(t)
	in.Platform.AcceptSecrets = [][]byte{testNextSecret}
	cfg, err := Compile(in)
	if err != nil {
		t.Fatal(err)
	}
	withPolicy := 0
	for i, z := range cfg.Zones {
		p := z.Policy
		if p == nil {
			if plain.Zones[i].Policy != nil {
				t.Errorf("zone %s lost its policy", z.Name)
			}
			continue
		}
		withPolicy++
		if p.ChallengeKey != ChallengeKey(testSecret, z.ID) {
			t.Errorf("zone %s: ChallengeKey is not the sign key", z.Name)
		}
		acc, err := p.Bot.ChallengeAccept()
		if err != nil || len(acc) != 1 || acc[0] != ChallengeKey(testNextSecret, z.ID) {
			t.Errorf("zone %s: accept keys %v, %v", z.Name, acc, err)
		}
		if p.Bot.VersionName() != BotConfigVersion {
			t.Errorf("zone %s: version name %q", z.Name, p.Bot.VersionName())
		}
		// Nothing but the version changed.
		pp := *plain.Zones[i].Policy
		bb := *pp.Bot
		bb.Version = p.Bot.Version
		pp.Bot = &bb
		if policyDigest(t, &pp) != policyDigest(t, p) {
			t.Errorf("zone %s: more than the bot version changed", z.Name)
		}
	}
	if withPolicy == 0 {
		t.Fatal("the fixture has no zone with a policy")
	}
	// The secrets themselves are never published.
	raw := encodeConfig(t, cfg)
	for _, s := range [][]byte{testSecret, testNextSecret} {
		if strings.Contains(raw, string(s)) || strings.Contains(raw, b64std(s)) {
			t.Error("a platform secret is in the config")
		}
	}
	// Without a secret, accept secrets are ignored (no sign key, no
	// accept keys).
	in = featuresPolicyInput(t)
	in.Platform.Secret = nil
	in.Platform.AcceptSecrets = [][]byte{testNextSecret}
	cfg, err = Compile(in)
	if err != nil {
		t.Fatal(err)
	}
	for _, z := range cfg.Zones {
		if z.Policy != nil && (z.Policy.ChallengeKey != "" || z.Policy.Bot.Version != BotConfigVersion) {
			t.Errorf("zone %s: keys without a secret: %+v", z.Name, z.Policy)
		}
	}
	// Too many accept secrets is a compile error naming the zone, never
	// a silent drop.
	in = featuresPolicyInput(t)
	in.Platform.AcceptSecrets = [][]byte{testNextSecret, []byte("a third secret")}
	if _, err := Compile(in); err == nil || !strings.Contains(err.Error(), "zn_sec") || !strings.Contains(err.Error(), "too many keys") {
		t.Fatalf("two accept secrets: %v", err)
	}
}

// Without AcceptSecrets the output is byte for byte what it was (the
// goldens are unchanged too), and the Bot.Version is the bare name.
func TestPolicyChallengeAcceptNone(t *testing.T) {
	a, err := Compile(featuresPolicyInput(t))
	if err != nil {
		t.Fatal(err)
	}
	in := featuresPolicyInput(t)
	in.Platform.AcceptSecrets = [][]byte{}
	b, err := Compile(in)
	if err != nil {
		t.Fatal(err)
	}
	if a.Digest != b.Digest {
		t.Fatal("an empty AcceptSecrets changed the config")
	}
	for _, z := range a.Zones {
		if z.Policy != nil && z.Policy.Bot.Version != BotConfigVersion {
			t.Errorf("zone %s: version %q", z.Name, z.Policy.Bot.Version)
		}
	}
}

// Invariant the accept keys depend on: every compiled Policy with a
// ChallengeKey has a Bot to carry them (edgeconfig.BotConfig.Version).
func TestPolicyChallengeKeyHasBot(t *testing.T) {
	for _, c := range append(featureCases(), goldenCases()...) {
		in := c.input(t)
		in.Platform.Secret = testSecret
		in.Platform.AcceptSecrets = [][]byte{testNextSecret}
		cfg, err := Compile(in)
		if err != nil {
			continue // cases that test compile errors
		}
		for _, z := range cfg.Zones {
			if p := z.Policy; p != nil && p.ChallengeKey != "" && p.Bot == nil {
				t.Errorf("%s: zone %s has a ChallengeKey but no Bot", c.name, z.Name)
			}
		}
	}
	// SetChallengeAccept on a nil Bot fails (the compiler reports it).
	p := &edgeconfig.Policy{ChallengeKey: ChallengeKey(testSecret, "zn_a")}
	if err := challengeAccept(p, Platform{Secret: testSecret, AcceptSecrets: [][]byte{testNextSecret}}, "zn_a"); err == nil {
		t.Fatal("accept keys for a policy without a Bot were dropped silently")
	}
}

func policyDigest(t *testing.T, p *edgeconfig.Policy) string {
	t.Helper()
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func encodeConfig(t *testing.T, c *edgeconfig.Config) string {
	t.Helper()
	var b bytes.Buffer
	if err := edgeconfig.Encode(&b, c); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func b64std(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
