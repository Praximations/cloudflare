// Package model defines the control plane's desired-state types: the objects
// users create through the API (zones, DNS records, routes, pools,
// certificates, …) together with their per-object validation rules.
//
// Rules:
//   - model imports nothing internal. Cross-object rules (uniqueness, references,
//     "the zone must still compile") live in the control package.
//   - The data plane (internal/edge/...) never imports model; it only sees the
//     compiled internal/edgeconfig contract.
//   - New settings are added as new fields whose zero value is backward
//     compatible, or with an explicit default applied by Defaults().
package model

import (
	"crypto/rand"
	"encoding/base32"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Rev is a global store revision. Every committed write transaction
// increments it by exactly one, except that the store skips numbers that an
// edge names beyond its latest, normally because it was restored from a
// backup and the edges know them already (store.Tx.SkipTo). Compiled edge
// configs carry the Rev they were built from.
type Rev uint64

// Meta is embedded in every persisted object.
type Meta struct {
	ID        string    `json:"id"`
	Version   uint64    `json:"version"` // per-object, bumped on every write; ETag / If-Match CAS
	ModRev    Rev       `json:"mod_rev"` // store revision of the last write
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// GetMeta returns m. Embedding Meta gives every object this method.
func (m *Meta) GetMeta() *Meta { return m }

// Entity is implemented by every persisted desired-state object.
type Entity interface {
	GetMeta() *Meta
	// ScopeID returns the parent scope used for scoped listing (usually the
	// zone ID), or "" for global objects.
	ScopeID() string
	// Validate checks per-object invariants only.
	Validate() error
}

// Collection names ("kinds"). A kind is the unit of storage; every backend
// stores documents keyed by (kind, id). New features add new kinds without
// touching the store.
const (
	KindZone        = "zones"
	KindRecord      = "dns_records"
	KindRoute       = "routes"
	KindPool        = "pools"
	KindCertificate = "certificates"
	KindChallenge   = "challenges"
	KindSystem      = "system"
)

// ID prefixes, so IDs are self-describing in logs and API responses.
const (
	PrefixZone        = "zn"
	PrefixRecord      = "rr"
	PrefixRoute       = "rt"
	PrefixPool        = "pl"
	PrefixCertificate = "ct"
	PrefixChallenge   = "ch"
)

var idEncoding = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// NewID returns prefix + "_" + 20 lowercase base32 characters (100 random bits).
func NewID(prefix string) string {
	var b [13]byte // 104 bits -> 21 chars; trimmed to 20 (100 bits)
	if _, err := rand.Read(b[:]); err != nil {
		panic("model: crypto/rand failed: " + err.Error())
	}
	return prefix + "_" + idEncoding.EncodeToString(b[:])[:20]
}

// FieldError describes one invalid field.
type FieldError struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

// ValidationError aggregates field errors. The API maps it to HTTP 422.
type ValidationError struct {
	Errors []FieldError `json:"errors"`
}

func (e *ValidationError) Error() string {
	if e == nil || len(e.Errors) == 0 {
		return "validation failed"
	}
	parts := make([]string, 0, len(e.Errors))
	for _, fe := range e.Errors {
		if fe.Field == "" {
			parts = append(parts, fe.Message)
		} else {
			parts = append(parts, fe.Field+": "+fe.Message)
		}
	}
	return "validation failed: " + strings.Join(parts, "; ")
}

// Add records a field error.
func (e *ValidationError) Add(field, format string, args ...any) {
	e.Errors = append(e.Errors, FieldError{Field: field, Message: fmt.Sprintf(format, args...)})
}

// Merge appends the errors of err (if it is, or wraps, a *ValidationError)
// under the given field prefix; any other non-nil error is added as a message.
// A nil error, or a nil *ValidationError, adds nothing.
func (e *ValidationError) Merge(prefix string, err error) {
	if err == nil {
		return
	}
	var ve *ValidationError
	if errors.As(err, &ve) {
		if ve == nil {
			return
		}
		for _, fe := range ve.Errors {
			f := fe.Field
			if prefix != "" {
				if f == "" {
					f = prefix
				} else {
					f = prefix + "." + f
				}
			}
			e.Errors = append(e.Errors, FieldError{Field: f, Message: fe.Message})
		}
		return
	}
	e.Add(prefix, "%s", err.Error())
}

// Err returns nil when no errors were recorded, else e.
func (e *ValidationError) Err() error {
	if e == nil || len(e.Errors) == 0 {
		return nil
	}
	return e
}

// Invalid is a convenience constructor for a single-field ValidationError.
func Invalid(field, format string, args ...any) error {
	ve := &ValidationError{}
	ve.Add(field, format, args...)
	return ve
}

// Duration is a time.Duration that marshals to JSON as a Go duration string
// ("10s", "1m30s").
type Duration time.Duration

// D converts to time.Duration.
func (d Duration) D() time.Duration { return time.Duration(d) }

func (d Duration) MarshalText() ([]byte, error) { return []byte(time.Duration(d).String()), nil }

func (d *Duration) UnmarshalText(b []byte) error {
	v, err := time.ParseDuration(string(b))
	if err != nil {
		return fmt.Errorf("invalid duration %q", string(b))
	}
	*d = Duration(v)
	return nil
}

// SystemItem holds control-plane singletons (store epoch, ACME account key,
// dev CA key pair, …). It is never exposed through the public API.
type SystemItem struct {
	Meta
	Data json.RawMessage `json:"data"`
}

func (s *SystemItem) ScopeID() string { return "" }
func (s *SystemItem) Validate() error {
	if s.ID == "" {
		return Invalid("id", "required")
	}
	return nil
}
