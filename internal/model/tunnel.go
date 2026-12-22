package model

import (
	"encoding/pem"
	"regexp"
	"slices"
	"strings"
	"time"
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

// Tunnel authentication modes (Tunnel.Auth): what connectors authenticate
// with.
const (
	TunnelAuthSecret      = "secret"        // the tunnel's secret (the default)
	TunnelAuthSecretOrKey = "secret_or_key" // the secret or a registered key: the migration mode
	TunnelAuthKey         = "key"           // a registered key; the tunnel has no secret
)

const (
	// NoTunnelSecret is the SecretSHA256 of a tunnel on auth "key": the
	// digest of no secret anybody can present (edgeconfig.NoTunnelSecret).
	// It is stored rather than "" because a control plane that predates key
	// authentication refuses to publish any config while one stored tunnel
	// has no valid digest: after a rollback it keeps publishing and every
	// edge refuses the tunnel's connectors.
	NoTunnelSecret = "0000000000000000000000000000000000000000000000000000000000000000"

	// MaxTunnelKeys bounds the public keys registered on one tunnel.
	MaxTunnelKeys = 8
	// MaxTunnelKeyPEM bounds one public key's PEM, in bytes (an ML-DSA-65
	// key takes about 2.8 KiB).
	MaxTunnelKeyPEM = 8 << 10

	// DefaultTunnelSecretGrace is how long a secret rotation keeps the
	// previous secret valid unless the request says otherwise.
	DefaultTunnelSecretGrace = 24 * time.Hour
	// MaxTunnelSecretGrace is the longest grace a rotation may ask for.
	MaxTunnelSecretGrace = 7 * 24 * time.Hour
)

var (
	// tunnelNameRe is a DNS-label-like name.
	tunnelNameRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	// tunnelKeyIDRe is a key id (edgeconfig.KeyIDFor).
	tunnelKeyIDRe = regexp.MustCompile(`^[0-9a-f]{16}$`)
	// tunnelKeyFingerprintRe is edgeconfig.PublicKeyFingerprint's format.
	tunnelKeyFingerprintRe = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// Tunnel is a secure tunnel (global). Its connectors authenticate as Auth
// says. The connector secret is shown once, when the tunnel is created or
// its secret rotated; only its SHA-256 is stored. Of a connector key only
// the public half ever reaches the control plane.
type Tunnel struct {
	Meta
	Name        string `json:"name"` // unique, label-like: ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$
	Description string `json:"description,omitempty"`
	// SecretSHA256 is the lowercase hex SHA-256 of the connector secret as
	// presented by connectors (NoTunnelSecret on auth "key"). Never returned
	// by the API (see Redacted).
	SecretSHA256 string `json:"secret_sha256,omitempty"`
	// Auth is one of the TunnelAuth* modes; "" is "secret" (stored that way,
	// so records of tunnels that never leave the default are unchanged).
	Auth string `json:"auth,omitempty"`
	// PreviousSecretSHA256 is the digest of the secret the last rotation
	// replaced, which connectors may still use until
	// PreviousSecretExpiresAt (UTC, whole seconds). Never returned by the
	// API.
	PreviousSecretSHA256    string    `json:"previous_secret_sha256,omitempty"`
	PreviousSecretExpiresAt time.Time `json:"previous_secret_expires_at,omitzero"`
	// PreviousSecretRev is the store revision of the rotation that replaced
	// it: an edge that runs an older config still takes it for the current
	// secret. 0 when there is none. Not shown by the API.
	PreviousSecretRev Rev `json:"previous_secret_rev,omitempty"`
	// Keys are the public keys registered for connectors, sorted by ID, at
	// most MaxTunnelKeys. They may be registered in any mode and are used in
	// "secret_or_key" and "key".
	Keys []TunnelKey `json:"keys,omitempty"`
}

// TunnelKey is one registered connector key: a public key, no secret.
type TunnelKey struct {
	ID          string `json:"id"`          // edgeconfig.KeyIDFor: 16 lowercase hex digits
	Alg         string `json:"alg"`         // "ed25519" or "mldsa65"
	Fingerprint string `json:"fingerprint"` // "sha256:" + hex SHA-256 of the public key
	// PublicKeyPEM is the key (PEM "PUBLIC KEY", PKIX). The API shows it on
	// the keys endpoints and leaves it out of tunnels.
	PublicKeyPEM string    `json:"public_key_pem,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
}

func (t *Tunnel) ScopeID() string { return "" }

// AuthMode returns Auth with "" read as TunnelAuthSecret.
func (t *Tunnel) AuthMode() string {
	if t.Auth == "" {
		return TunnelAuthSecret
	}
	return t.Auth
}

// InGrace reports whether the previous secret is still valid at now.
func (t *Tunnel) InGrace(now time.Time) bool {
	return t.PreviousSecretSHA256 != "" && now.Before(t.PreviousSecretExpiresAt)
}

// DropPreviousSecret revokes the secret the last rotation replaced, if any.
func (t *Tunnel) DropPreviousSecret() {
	t.PreviousSecretSHA256, t.PreviousSecretExpiresAt, t.PreviousSecretRev = "", time.Time{}, 0
}

// Key returns the registered key id, or nil.
func (t *Tunnel) Key(id string) *TunnelKey {
	for i := range t.Keys {
		if t.Keys[i].ID == id {
			return &t.Keys[i]
		}
	}
	return nil
}

// Redacted returns a copy without the secrets' hashes and the keys' PEM,
// for API responses.
func (t *Tunnel) Redacted() *Tunnel {
	cp := *t
	cp.SecretSHA256 = ""
	cp.PreviousSecretSHA256 = ""
	cp.PreviousSecretRev = 0
	cp.Keys = slices.Clone(t.Keys)
	for i := range cp.Keys {
		cp.Keys[i].PublicKeyPEM = ""
	}
	return &cp
}

// View returns the tunnel as API responses show it at now: redacted, and
// with previous_secret_expires_at only while the previous secret is valid.
func (t *Tunnel) View(now time.Time) *Tunnel {
	cp := t.Redacted()
	if !t.InGrace(now) {
		cp.PreviousSecretExpiresAt = time.Time{}
	}
	return cp
}

// Normalize trims the name and description, stores auth "secret" as "" and
// sorts the keys.
func (t *Tunnel) Normalize() {
	t.Name = strings.TrimSpace(t.Name)
	t.Description = strings.TrimSpace(t.Description)
	if t.Auth == TunnelAuthSecret {
		t.Auth = ""
	}
	slices.SortFunc(t.Keys, func(a, b TunnelKey) int { return strings.Compare(a.ID, b.ID) })
}

// Validate checks the name, the description and the shape of the
// credentials. (Whether a key is a usable public key of its algorithm is
// checked by the control plane, when it is registered.)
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
	switch t.AuthMode() {
	case TunnelAuthSecret, TunnelAuthSecretOrKey:
	case TunnelAuthKey:
		if t.SecretSHA256 != NoTunnelSecret || t.PreviousSecretSHA256 != "" {
			ve.Add("auth", "a tunnel on auth %q has no secret", TunnelAuthKey)
		}
	default:
		ve.Add("auth", "must be %q, %q or %q", TunnelAuthSecret, TunnelAuthSecretOrKey, TunnelAuthKey)
	}
	switch {
	case t.PreviousSecretSHA256 != "" && !IsSHA256Hex(t.PreviousSecretSHA256):
		ve.Add("previous_secret_sha256", "must be a lowercase hex SHA-256")
	case (t.PreviousSecretSHA256 == "") != t.PreviousSecretExpiresAt.IsZero():
		ve.Add("previous_secret_expires_at", "must be set exactly when there is a previous secret")
	}
	t.validateKeys(ve)
	return ve.Err()
}

func (t *Tunnel) validateKeys(ve *ValidationError) {
	if len(t.Keys) > MaxTunnelKeys {
		ve.Add("keys", "at most %d keys", MaxTunnelKeys)
		return
	}
	for i, k := range t.Keys {
		field := func(name string) string { return "keys[" + k.ID + "]." + name }
		if !tunnelKeyIDRe.MatchString(k.ID) {
			ve.Add("keys", "key %d: invalid id", i)
			continue
		}
		if i > 0 && t.Keys[i-1].ID >= k.ID {
			ve.Add("keys", "must be sorted by id, without duplicates")
		}
		if k.Alg != "ed25519" && k.Alg != "mldsa65" {
			ve.Add(field("alg"), "must be ed25519 or mldsa65")
		}
		if !tunnelKeyFingerprintRe.MatchString(k.Fingerprint) {
			ve.Add(field("fingerprint"), "must be sha256: and 64 hex digits")
		}
		if len(k.PublicKeyPEM) > MaxTunnelKeyPEM {
			ve.Add(field("public_key_pem"), "at most %d bytes", MaxTunnelKeyPEM)
		} else if b, _ := pem.Decode([]byte(k.PublicKeyPEM)); b == nil || b.Type != "PUBLIC KEY" {
			ve.Add(field("public_key_pem"), `must be a PEM "PUBLIC KEY" block`)
		}
	}
}

// TunnelRef returns the tunnel ID an origin address refers to, and whether
// it is a tunnel reference at all.
func TunnelRef(address string) (string, bool) {
	if !strings.HasPrefix(address, TunnelPrefix) {
		return "", false
	}
	return address[len(TunnelPrefix):], true
}
