package edgeconfig

import (
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// newerEncoding returns c as a later build would encode it: edit adds
// settings to the encoding, and the digest covers the result.
func newerEncoding(t *testing.T, c *Config, edit func(string) string) []byte {
	t.Helper()
	enc := func(c Config) string {
		var b bytes.Buffer
		if err := Encode(&b, &c); err != nil {
			t.Fatal(err)
		}
		return edit(strings.TrimSuffix(b.String(), "\n"))
	}
	bare := *c
	bare.Rev, bare.Digest, bare.Generated, bare.Signatures = 0, "", time.Time{}, nil
	sum := sha256.Sum256([]byte(enc(bare)))
	full := *c
	full.Digest = hex.EncodeToString(sum[:])
	return []byte(enc(full))
}

func newerConfig(t *testing.T) (*Config, []byte) {
	t.Helper()
	c := Empty()
	c.Epoch, c.Rev, c.Generated = "e<1>", 7, time.Date(2026, 12, 23, 1, 2, 3, 0, time.UTC)
	c.Zones = []Zone{{ID: "z1", Name: "a.test", Settings: ZoneSettings{SSLMode: "full", MinTLSVersion: "1.2"}, Records: []string{"a.test. 300 IN TXT \"<&>\""}}}
	c.Signatures = []Signature{{KeyID: "k", Alg: "ed25519", Sig: "AA=="}}
	raw := newerEncoding(t, c, func(s string) string {
		s = strings.Replace(s, `"ssl_mode":"full"`, `"x_test_setting":true,"ssl_mode":"full"`, 1)
		return strings.Replace(s, `,"zones":`, `,"x_test_list":[{"id":"eu"}],"zones":`, 1)
	})
	return c, raw
}

func TestDecodeKeepsUnknownSettings(t *testing.T) {
	want, raw := newerConfig(t)
	c, err := Decode(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if !c.NewerContent() || !slices.Equal(c.IgnoredSettings(), []string{"x_test_list", "zones[].settings.x_test_setting"}) {
		t.Fatalf("NewerContent %v, ignored %q", c.NewerContent(), c.IgnoredSettings())
	}
	if c.Rev != 7 || c.Zones[0].Settings.SSLMode != "full" || !c.Generated.Equal(want.Generated) {
		t.Fatalf("decoded %+v", c)
	}
	if ComputeDigest(c) != c.Digest {
		t.Fatal("ComputeDigest does not return the received digest")
	}
	var b bytes.Buffer
	if err := Encode(&b, c); err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSuffix(b.String(), "\n"); got != string(raw) {
		t.Fatalf("Encode:\n%s\nwant\n%s", got, raw)
	}

	// The members the digest leaves out can change.
	cp := *c
	cp.Rev, cp.Signatures = 9, nil
	b.Reset()
	if err := Encode(&b, &cp); err != nil {
		t.Fatal(err)
	}
	if again, err := Decode(&b); err != nil || again.Rev != 9 || !again.NewerContent() || again.Digest != c.Digest {
		t.Fatalf("re-encoded with another rev: %v", err)
	}
}

func TestEditedNewerConfig(t *testing.T) {
	_, raw := newerConfig(t)
	c, err := Decode(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	c.Zones[0].Settings.SSLMode = "off"
	if ComputeDigest(c) == c.Digest {
		t.Fatal("an edited config keeps the received digest")
	}
	if err := Encode(&bytes.Buffer{}, c); !errors.Is(err, ErrEditedConfig) {
		t.Fatalf("Encode of an edited config: %v", err)
	}
	if _, err := EncodeGzip(c); !errors.Is(err, ErrEditedConfig) {
		t.Fatalf("EncodeGzip of an edited config: %v", err)
	}
}

func TestDecodeRefusesTamperedNewerConfig(t *testing.T) {
	_, raw := newerConfig(t)
	s := string(raw)
	for name, bad := range map[string]string{
		"unknown value":           strings.Replace(s, `"x_test_setting":true`, `"x_test_setting":false`, 1),
		"unknown setting removed": strings.Replace(s, `"x_test_setting":true,`, ``, 1),
		"unknown setting added":   strings.Replace(s, `"x_test_list"`, `"x":1,"x_test_list"`, 1),
		"known value":             strings.Replace(s, `"ssl_mode":"full"`, `"ssl_mode":"off"`, 1),
		"second rev":              strings.Replace(s, `,"zones":`, `,"rev":9,"zones":`, 1),
		"second rev, other case":  strings.Replace(s, `,"zones":`, `,"Rev":9,"zones":`, 1),
		"second zones":            strings.Replace(s, `,"signatures":`, `,"zones":[],"signatures":`, 1),
		"member after signatures": strings.TrimSuffix(s, "}") + `,"zones":[]}`,
		"member before schema":    strings.Replace(s, `{"schema"`, `{"x":1,"schema"`, 1),
		"epoch":                   strings.Replace(s, `"epoch":"e`, `"epoch":"f`, 1),
	} {
		if bad == s {
			t.Fatalf("%s: the case changes nothing", name)
		}
		if c, err := Decode(strings.NewReader(bad)); !errors.Is(err, ErrDigestMismatch) {
			t.Errorf("%s: %v (config %+v)", name, err, c)
		}
	}
	for name, good := range map[string]string{
		"white space": strings.Replace(s, `,"zones":`, " ,\n \"zones\" : ", 1),
		"other rev":   strings.Replace(s, `"rev":7`, `"rev":8`, 1), // the signature covers it, not the digest
	} {
		if _, err := Decode(strings.NewReader(good)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestSignNewerConfig: a config with settings this build does not know is
// signed, verified and passed on like any other: the signatures cover the
// received content.
func TestSignNewerConfig(t *testing.T) {
	_, raw := newerConfig(t)
	c, err := Decode(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	digest := c.Digest
	c.Signatures = nil
	for _, k := range []ed25519.PrivateKey{key(t, 1), key(t, 2)} {
		if err := Sign(c, k); err != nil {
			t.Fatal(err)
		}
	}
	if err := SignWith(c, mlSigner(t, mlKey(t, 1))); err != nil {
		t.Fatal(err)
	}
	if c.Digest != digest || len(c.Signatures) != 3 {
		t.Fatalf("signing changed the digest from %s to %s (%d signatures)", digest, c.Digest, len(c.Signatures))
	}
	all := trustEdML(t, key(t, 1), mlKey(t, 1))
	if _, err := all.Add(AlgEd25519, edPub(key(t, 2))); err != nil {
		t.Fatal(err)
	}
	policy, err := NewTrustPolicy(all, []string{AlgEd25519, AlgMLDSA65})
	if err != nil {
		t.Fatal(err)
	}
	// relay encodes c as edit leaves it and decodes that.
	relay := func(edit func(*Config)) *Config {
		t.Helper()
		cp := *c
		edit(&cp)
		b, err := EncodeGzip(&cp)
		if err != nil {
			t.Fatal(err)
		}
		zr, err := gzip.NewReader(bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		out, err := Decode(zr)
		if err != nil {
			t.Fatal(err)
		}
		if !out.NewerContent() || out.Digest != digest || ComputeDigest(out) != digest {
			t.Fatalf("relayed: digest %s, computed %s, want %s", out.Digest, ComputeDigest(out), digest)
		}
		return out
	}
	verify := func(name string, x *Config, keys Keys, want string) {
		t.Helper()
		if err := Verify(x, keys); want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%s: Verify: %v, want %q", name, err, want)
		}
	}
	same := relay(func(*Config) {})
	verify("unchanged", same, all, "")
	verify("unchanged, one key", same, NewKeys(edPub(key(t, 2))), "")
	verify("unchanged, another key", same, NewKeys(edPub(key(t, 3))), ErrUnsigned.Error())
	if checks, err := policy.Verify(same); err != nil || len(checks) != 2 || !checks[0].Verified || !checks[1].Verified {
		t.Errorf("unchanged: TrustPolicy.Verify: %+v, %v", checks, err)
	}
	for _, ch := range CheckSignatures(same, all) {
		if !ch.Trusted || !ch.Valid {
			t.Errorf("unchanged: CheckSignatures: %+v", ch)
		}
	}

	verify("generated changed", relay(func(x *Config) { x.Generated = x.Generated.Add(time.Hour) }), all, "")
	verify("rev changed", relay(func(x *Config) { x.Rev++ }), all, "invalid signature")
	verify("signatures removed", relay(func(x *Config) { x.Signatures = nil }), all, ErrUnsigned.Error())
	oneLeft := relay(func(x *Config) { x.Signatures = x.Signatures[1:2] })
	verify("one signature left", oneLeft, NewKeys(edPub(key(t, 1)), edPub(key(t, 2))), "")
	verify("one signature left", oneLeft, all, AlgMLDSA65)
	if _, err := policy.Verify(oneLeft); !errors.Is(err, ErrUnsigned) {
		t.Errorf("one signature left: TrustPolicy.Verify: %v", err)
	}

	// Signed again after the relay, by a key more.
	if err := Sign(oneLeft, key(t, 3)); err != nil {
		t.Fatal(err)
	}
	c = oneLeft
	verify("signed again", relay(func(*Config) {}), NewKeys(edPub(key(t, 3))), "")

	// An edited config fails its signatures. It can be signed again, but
	// what it holds beyond its fields is unknown: it cannot be encoded.
	c.Zones[0].Name = "b.test"
	verify("edited", c, NewKeys(edPub(key(t, 3))), ErrDigestMismatch.Error())
	if err := Sign(c, key(t, 3)); err != nil {
		t.Fatal(err)
	}
	if _, err := EncodeGzip(c); !errors.Is(err, ErrEditedConfig) {
		t.Errorf("Encode of an edited config that was signed again: %v", err)
	}
}

func TestUnmet(t *testing.T) {
	defer func(old []string) { implements = old }(implements)
	implements = []string{"b", "dns:b"}
	http, dns := Unmet(&Zone{Requires: []string{"c", "dns:c", "b", "dns:b", "a", "dns:", "c", "dns:c", "x-dns:"}})
	if !slices.Equal(http, []string{"c", "a", "x-dns:"}) || !slices.Equal(dns, []string{"dns:c", "dns:"}) {
		t.Fatalf("Unmet = %q, %q", http, dns)
	}
	if http, dns := Unmet(&Zone{}); http != nil || dns != nil {
		t.Fatalf("Unmet of a zone without requirements = %q, %q", http, dns)
	}

	// The time grows with the number of names, not with its square.
	z := Zone{Requires: make([]string, 50000)}
	for i := range z.Requires {
		z.Requires[i] = strings.Repeat("x", 250) + strconv.Itoa(1e6+i)
	}
	start := time.Now()
	if http, _ := Unmet(&z); len(http) != len(z.Requires) {
		t.Fatalf("%d of %d names", len(http), len(z.Requires))
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("%d names took %v", len(z.Requires), d)
	}
}
