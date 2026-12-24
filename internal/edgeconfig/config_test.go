package edgeconfig

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"
)

func sample() *Config {
	c := &Config{
		Schema: SchemaVersion, Epoch: "e1", Rev: 7,
		Generated: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		Platform:  Platform{ProxiedTTL: 300, CDNLoopToken: "platform"},
		Zones: []Zone{{ID: "zn_1", Name: "example.com",
			Records: []string{"example.com. 300 IN A 192.0.2.1"},
			Hosts:   []Host{{Name: "www.example.com", Routes: []Route{{ID: "rt_1", PathPrefix: "/", Pools: []string{"pl_1"}}}}},
		}},
		Pools: []Pool{{ID: "pl_1", Name: "web", Strategy: "round_robin", Origins: []Origin{{Key: "pl_1/a", Name: "a", Address: "192.0.2.10", Port: 80, Weight: 1}}}},
		Certs: []Cert{},
	}
	c.Digest = ComputeDigest(c)
	return c
}

func TestEncodeDecodeRoundTrip(t *testing.T) {
	c := sample()
	b, err := encodeBytes(c)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Decode(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	if got.Digest != c.Digest || got.Rev != c.Rev || got.Zones[0].Name != "example.com" {
		t.Fatalf("round trip mismatch: %+v", got)
	}
}

func TestEncodeGzipDecodes(t *testing.T) {
	c := sample()
	b, err := EncodeGzip(c)
	if err != nil {
		t.Fatal(err)
	}
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decode(bytes.NewReader(raw)); err != nil {
		t.Fatal(err)
	}
}

func TestDigestIgnoresBookkeeping(t *testing.T) {
	a, b := sample(), sample()
	b.Rev = 99
	b.Generated = time.Now()
	b.Signatures = []Signature{{KeyID: "k1", Alg: "ed25519", Sig: "AAAA"}}
	if ComputeDigest(a) != ComputeDigest(b) {
		t.Fatal("digest must ignore Rev, Generated and Signatures")
	}
	b.Zones[0].Records = append(b.Zones[0].Records, "example.com. 300 IN TXT \"x\"")
	if ComputeDigest(a) == ComputeDigest(b) {
		t.Fatal("digest must change with content")
	}
}

func TestDecodeRejectsTamperedContent(t *testing.T) {
	b, err := encodeBytes(sample())
	if err != nil {
		t.Fatal(err)
	}
	tampered := bytes.Replace(b, []byte("192.0.2.1"), []byte("192.0.2.9"), 1)
	if _, err := Decode(bytes.NewReader(tampered)); err == nil || !strings.Contains(err.Error(), "digest mismatch") {
		t.Fatalf("want digest mismatch, got %v", err)
	}
}

func TestDecodeSchemaSkew(t *testing.T) {
	for _, schema := range []int{0, SchemaVersion + 1} {
		c := sample()
		c.Schema = schema
		c.Digest = ""
		b, _ := json.Marshal(c)
		_, err := Decode(bytes.NewReader(b))
		var se *SchemaError
		if !errors.As(err, &se) || se.Got != schema {
			t.Fatalf("schema %d: want SchemaError, got %v", schema, err)
		}
	}
}

// A later schema is reported as such, also if a member has a form that this
// build cannot read.
func TestDecodeSchemaBeforeMembers(t *testing.T) {
	for _, member := range []string{`"generated":"today"`, `"platform":{"proxied_ttl":"5m"}`, `"platform":{"proxied_ttl":4294967296}`, `"zones":{}`, `"max_stale":"1d"`, `"max_stale":60`} {
		var se *SchemaError
		if _, err := Decode(strings.NewReader(fmt.Sprintf(`{"schema":%d,%s}`, SchemaVersion+1, member))); !errors.As(err, &se) || se.Got != SchemaVersion+1 {
			t.Errorf("%s in schema %d: %v", member, SchemaVersion+1, err)
		}
		if _, err := Decode(strings.NewReader(fmt.Sprintf(`{"schema":%d,%s}`, SchemaVersion, member))); err == nil || errors.As(err, &se) {
			t.Errorf("%s in schema %d: %v", member, SchemaVersion, err)
		}
	}
	if _, err := Decode(strings.NewReader(fmt.Sprintf(`{"schema":%d,"rev":`, SchemaVersion+1))); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("truncated: %v", err)
	}
}

// endless is a body that never ends.
type endless struct{ read int }

func (e *endless) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = ' '
	}
	e.read += len(p)
	return len(p), nil
}

// Decode stops where the config ends, or where it is wrong: what a server
// sends after that costs nothing.
func TestDecodeReadsNothingAfterTheConfig(t *testing.T) {
	b, err := encodeBytes(sample())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		text string
		ok   bool
	}{{string(b), true}, {fmt.Sprintf(`{"schema":%d}`, SchemaVersion+1), false}, {"!", false}} {
		var rest endless
		if _, err := Decode(io.MultiReader(strings.NewReader(tc.text), &rest)); (err == nil) != tc.ok {
			t.Errorf("%.12s: %v", tc.text, err)
		}
		if rest.read > 0 {
			t.Errorf("%.12s: read %d bytes after it", tc.text, rest.read)
		}
	}
}

// An epoch travels as a JSON string: an invalid UTF-8 one would arrive
// changed (each invalid byte as a 3-byte U+FFFD), possibly over the limit,
// so CheckEpoch refuses it; multi-byte characters count in bytes.
func TestCheckEpoch(t *testing.T) {
	for _, tt := range []struct {
		epoch string
		ok    bool
	}{
		{"", true},
		{strings.Repeat("\u00e9", MaxEpochLen/2), true},
		{strings.Repeat("\u00e9", MaxEpochLen/2) + "e", false},
		{"epoch-\xff", false},
		{strings.Repeat("\xff", MaxEpochLen/3), false},
	} {
		if err := CheckEpoch(tt.epoch); (err == nil) != tt.ok || (err != nil && strings.Contains(err.Error(), tt.epoch)) {
			t.Errorf("CheckEpoch(%q) = %v", tt.epoch, err)
		}
	}
}

func TestDecodeEpochBound(t *testing.T) {
	tests := []struct {
		name  string
		epoch string
		ok    bool
	}{
		{"empty", "", true},
		{"at the limit", strings.Repeat("e", MaxEpochLen), true},
		{"one over", strings.Repeat("e", MaxEpochLen+1), false},
		{"far over", strings.Repeat("e", 1<<20+1), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := sample()
			c.Epoch = tt.epoch
			c.Digest = ComputeDigest(c) // a valid digest: only the bound may refuse it
			b, err := encodeBytes(c)
			if err != nil {
				t.Fatal(err)
			}
			got, err := Decode(bytes.NewReader(b))
			if tt.ok {
				if err != nil || got.Epoch != tt.epoch {
					t.Fatalf("Decode = %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "exceeds the limit") {
				t.Fatalf("Decode = %v, want an epoch bound error", err)
			}
			if len(err.Error()) > 200 {
				t.Fatalf("the error quotes the epoch: %d bytes", len(err.Error()))
			}
		})
	}
}

func TestDecodeGarbage(t *testing.T) {
	for _, in := range []string{"", "{", "[]", "null x", `{"schema":"one"}`} {
		if _, err := Decode(strings.NewReader(in)); err == nil {
			t.Errorf("%q: want error", in)
		}
	}
}

func TestComputeDigestUnmarshalable(t *testing.T) {
	c := sample()
	c.Zones[0].Cache = &Cache{PurgedBefore: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)}
	if d := ComputeDigest(c); d != "" {
		t.Fatalf("want empty digest for unmarshalable config, got %q", d)
	}
	if _, err := encodeBytes(c); err == nil {
		t.Fatal("Encode must fail for unmarshalable config")
	}
}

func TestEmptyIsValid(t *testing.T) {
	b, err := encodeBytes(Empty())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decode(bytes.NewReader(b)); err != nil {
		t.Fatal(err)
	}
}

func TestDurationJSON(t *testing.T) {
	var d Duration
	if err := json.Unmarshal([]byte(`"1m30s"`), &d); err != nil || time.Duration(d) != 90*time.Second {
		t.Fatalf("got %v %v", d, err)
	}
	b, _ := json.Marshal(Duration(2 * time.Second))
	if string(b) != `"2s"` {
		t.Fatalf("got %s", b)
	}
}

func encodeBytes(c *Config) ([]byte, error) {
	var buf bytes.Buffer
	err := Encode(&buf, c)
	return buf.Bytes(), err
}
