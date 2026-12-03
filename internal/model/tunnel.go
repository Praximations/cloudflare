package model

import (
	"regexp"
	"strings"
)

// Tunnels: secure tunnels that outbound-only connectors attach to. Pool
// origins address a tunnel as "tunnel:<id>" (TunnelPrefix).

const (
	KindTunnel   = "tunnels"
	PrefixTunnel = "tn"
)

// Tunnel limits.
const (
	MaxTunnels           = 1000
	maxTunnelDescription = 1024
)

// tunnelNameRe is a DNS-label-like name.
var tunnelNameRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// Tunnel is a secure tunnel (global). The connector secret is shown once,
// when the tunnel is created or its secret rotated; only its SHA-256 is
// stored.
type Tunnel struct {
	Meta
	Name        string `json:"name"` // unique, label-like: ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$
	Description string `json:"description,omitempty"`
	// SecretSHA256 is the lowercase hex SHA-256 of the connector secret as
	// presented by connectors. Never returned by the API (see Redacted).
	SecretSHA256 string `json:"secret_sha256,omitempty"`
}

func (t *Tunnel) ScopeID() string { return "" }

// Redacted returns a copy without the secret hash, for API responses.
func (t *Tunnel) Redacted() *Tunnel {
	cp := *t
	cp.SecretSHA256 = ""
	return &cp
}

// Normalize trims the name and description.
func (t *Tunnel) Normalize() {
	t.Name = strings.TrimSpace(t.Name)
	t.Description = strings.TrimSpace(t.Description)
}

// Validate checks the name, description and secret hash.
func (t *Tunnel) Validate() error {
	ve := &ValidationError{}
	if !tunnelNameRe.MatchString(t.Name) {
		ve.Add("name", "must be 1-63 characters of a-z, 0-9 and '-', not starting or ending with '-'")
	}
	if len(t.Description) > maxTunnelDescription || !printableText(t.Description) {
		ve.Add("description", "must be at most %d bytes of printable text", maxTunnelDescription)
	}
	if !IsSHA256Hex(t.SecretSHA256) {
		ve.Add("secret_sha256", "must be a lowercase hex SHA-256")
	}
	return ve.Err()
}

// TunnelRef returns the tunnel ID an origin address refers to, and whether
// it is a tunnel reference at all.
func TunnelRef(address string) (string, bool) {
	if !strings.HasPrefix(address, TunnelPrefix) {
		return "", false
	}
	return address[len(TunnelPrefix):], true
}
