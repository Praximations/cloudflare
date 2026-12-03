// Package edgeconfig is THE contract between the control plane and the data
// plane: a plain-data, versioned wire schema for a compiled, immutable edge
// configuration.
//
// Rules:
//   - stdlib only, no internal imports. Both planes import this package; the
//     data plane imports nothing else from the control plane.
//   - Adding an optional field does not bump SchemaVersion. Removing a field,
//     changing semantics, or adding a field that an older edge would be UNSAFE
//     to ignore (e.g. a security rule section) bumps SchemaVersion.
//   - Everything is already resolved: names are canonical, defaults are
//     applied, lists are sorted deterministically. The edge does no lookups
//     against desired state.
package edgeconfig

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"time"
)

const (
	// SchemaVersion is the schema this build produces and understands.
	SchemaVersion = 1
	// MinSchema is the oldest schema this build still accepts.
	MinSchema = 1
)

// Config is one complete, immutable edge configuration.
type Config struct {
	Schema    int       `json:"schema"`
	Epoch     string    `json:"epoch"`     // store identity; changes if the store is reset
	Rev       uint64    `json:"rev"`       // store revision this config was compiled from
	Digest    string    `json:"digest"`    // sha256 of content, excluding Rev/Digest/Generated
	Generated time.Time `json:"generated"` // informational

	Platform       Platform        `json:"platform"`
	Zones          []Zone          `json:"zones"`           // sorted by Name
	Pools          []Pool          `json:"pools"`           // sorted by ID
	Certs          []Cert          `json:"certs"`           // sorted by ID
	HTTPChallenges []HTTPChallenge `json:"http_challenges,omitempty"` // sorted by Host, Token
}

// Platform holds platform-wide parameters every edge must agree on.
type Platform struct {
	// EdgeAddrs are the addresses proxied names resolve to.
	EdgeAddrs []EdgeAddr `json:"edge_addrs"`
	// ProxiedTTL is the TTL of synthesised answers for proxied names.
	ProxiedTTL uint32 `json:"proxied_ttl"`
	// CDNLoopToken identifies this platform in the CDN-Loop header (RFC 8586).
	CDNLoopToken string `json:"cdn_loop_token"`
}

// EdgeAddr is one address that proxied names may resolve to. NodeID/Region
// are informational now and become steering inputs once the fleet exists.
type EdgeAddr struct {
	IP     string `json:"ip"`
	NodeID string `json:"node_id,omitempty"`
	Region string `json:"region,omitempty"`
	Weight int    `json:"weight,omitempty"`
}

// Zone is a compiled zone.
type Zone struct {
	ID       string       `json:"id"`
	Name     string       `json:"name"` // canonical, no trailing dot
	Settings ZoneSettings `json:"settings"`
	// Records are FINAL zone-file lines with absolute, dot-terminated owner
	// names ("www.example.com. 300 IN A 192.0.2.1"), including the
	// synthesised apex SOA and NS and merged ACME dns-01 TXT records. Records
	// of proxied names with type A/AAAA/CNAME are NOT included; see Proxied.
	Records []string `json:"records"`
	// Proxied lists names that are answered with Platform.EdgeAddrs (A and
	// AAAA) instead of origin data. Other types at those names stay in Records.
	Proxied []ProxiedName `json:"proxied,omitempty"` // sorted by Name
	// Hosts are hostnames the edge serves over HTTP(S) for this zone.
	Hosts []Host `json:"hosts,omitempty"` // sorted by Name
}

// ZoneSettings is the edge-relevant subset of zone settings.
type ZoneSettings struct {
	SSLMode        string `json:"ssl_mode"`        // off | flexible | full | strict
	AlwaysUseHTTPS bool   `json:"always_use_https"`
	MinTLSVersion  string `json:"min_tls_version"` // "1.2" | "1.3"
	WebSockets     bool   `json:"websockets"`
}

// ProxiedName is a DNS name answered with edge addresses.
type ProxiedName struct {
	Name string `json:"name"` // canonical; may be a wildcard ("*.example.com")
}

// Host is an HTTP-served hostname with routes in final match order.
type Host struct {
	Name   string  `json:"name"` // exact or "*.parent"
	Routes []Route `json:"routes"`
}

// Route is one compiled routing rule.
type Route struct {
	ID         string   `json:"id"`          // route ID, or "dns:<record name>" for implicit routes
	PathPrefix string   `json:"path_prefix"` // "/" matches everything; segment-aware
	Pools      []string `json:"pools"`       // pool IDs in failover order
	HostHeader string   `json:"host_header,omitempty"`
}

// Pool is a compiled origin pool.
type Pool struct {
	ID          string       `json:"id"` // pool ID, or "dns:<record name>" for implicit pools
	Name        string       `json:"name"`
	Strategy    string       `json:"strategy"` // round_robin | random | ip_hash | least_requests
	MinHealthy  int          `json:"min_healthy"`
	Origins     []Origin     `json:"origins"` // enabled origins only
	HealthCheck *HealthCheck `json:"health_check,omitempty"`
	Outlier     Outlier      `json:"outlier"`
}

// Origin is one upstream. Key ("<pool id>/<origin name>") is stable across
// configs and keys runtime state (health, ejection, counters).
type Origin struct {
	Key     string `json:"key"`
	Name    string `json:"name"`
	Address string `json:"address"` // IP literal, hostname, or "tunnel:<id>"
	Port    uint16 `json:"port,omitempty"`
	Weight  int    `json:"weight"` // >= 1
}

// HealthCheck is a compiled active health check (defaults applied).
type HealthCheck struct {
	Type       string   `json:"type"` // http | https | tcp
	Path       string   `json:"path,omitempty"`
	Host       string   `json:"host,omitempty"`
	ExpectLo   int      `json:"expect_lo,omitempty"`
	ExpectHi   int      `json:"expect_hi,omitempty"`
	Interval   Duration `json:"interval"`
	Timeout    Duration `json:"timeout"`
	Rise       int      `json:"rise"`
	Fall       int      `json:"fall"`
	SkipVerify bool     `json:"skip_verify,omitempty"`
}

// Outlier is compiled passive health configuration (defaults applied).
type Outlier struct {
	ConsecutiveFailures int      `json:"consecutive_failures"`
	BaseEjection        Duration `json:"base_ejection"`
	MaxEjectedPercent   int      `json:"max_ejected_percent"`
}

// Cert is a certificate the edge may serve.
type Cert struct {
	ID        string    `json:"id"`
	ZoneID    string    `json:"zone_id"`
	Hostnames []string  `json:"hostnames"`
	ChainPEM  string    `json:"chain_pem"` // leaf first
	KeyPEM    string    `json:"key_pem"`
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
	Priority  int       `json:"priority"` // uploaded 2 > managed 1
}

// HTTPChallenge is an ACME http-01 response served at
// http://<Host>/.well-known/acme-challenge/<Token>.
type HTTPChallenge struct {
	Host    string `json:"host"`
	Token   string `json:"token"`
	KeyAuth string `json:"key_auth"`
}

// Duration marshals as a Go duration string.
type Duration time.Duration

func (d Duration) D() time.Duration { return time.Duration(d) }

func (d Duration) MarshalText() ([]byte, error) { return []byte(time.Duration(d).String()), nil }

func (d *Duration) UnmarshalText(b []byte) error {
	v, err := time.ParseDuration(string(b))
	if err != nil {
		return fmt.Errorf("edgeconfig: invalid duration %q", string(b))
	}
	*d = Duration(v)
	return nil
}

// ---- encoding -------------------------------------------------------------

// ContentType is the media type of the encoded form.
const ContentType = "application/vnd.platform.edgeconfig+json"

// Encode writes c as JSON.
func Encode(w io.Writer, c *Config) error {
	enc := json.NewEncoder(w)
	return enc.Encode(c)
}

// EncodeGzip returns the gzip-compressed JSON encoding of c.
func EncodeGzip(c *Config) ([]byte, error) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if err := Encode(zw, c); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// MaxEncodedSize bounds a decoded config (defence against unbounded input).
const MaxEncodedSize = 512 << 20

// Decode reads a JSON config and checks its schema version and digest.
func Decode(r io.Reader) (*Config, error) {
	dec := json.NewDecoder(io.LimitReader(r, MaxEncodedSize))
	var c Config
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("edgeconfig: decode: %w", err)
	}
	if c.Schema < MinSchema || c.Schema > SchemaVersion {
		return nil, &SchemaError{Got: c.Schema}
	}
	if c.Digest != "" {
		if d := ComputeDigest(&c); d != c.Digest {
			return nil, fmt.Errorf("edgeconfig: digest mismatch (have %s, computed %s)", c.Digest, d)
		}
	}
	return &c, nil
}

// SchemaError reports an unsupported schema version (CP/edge version skew).
type SchemaError struct{ Got int }

func (e *SchemaError) Error() string {
	return fmt.Sprintf("edgeconfig: unsupported schema %d (this build supports %d..%d)", e.Got, MinSchema, SchemaVersion)
}

// ComputeDigest returns the hex sha256 of c's content, ignoring Rev, Digest
// and Generated, so two compilations of identical content share a digest.
func ComputeDigest(c *Config) string {
	cp := *c
	cp.Rev = 0
	cp.Digest = ""
	cp.Generated = time.Time{}
	b, err := json.Marshal(&cp)
	if err != nil {
		panic("edgeconfig: marshal for digest: " + err.Error())
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// Empty returns a valid config with no content (used before the first sync).
func Empty() *Config {
	c := &Config{Schema: SchemaVersion, Platform: Platform{ProxiedTTL: 300, CDNLoopToken: "platform"}}
	c.Digest = ComputeDigest(c)
	return c
}
