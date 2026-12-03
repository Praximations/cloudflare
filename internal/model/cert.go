package model

import (
	"fmt"
	"time"
)

// CertSource says where a certificate came from.
type CertSource string

const (
	CertManaged  CertSource = "managed"  // issued and renewed by the platform
	CertUploaded CertSource = "uploaded" // supplied by the user; never renewed
)

// CertStatus is the lifecycle state of a certificate.
type CertStatus string

const (
	CertPending CertStatus = "pending" // waiting for (re-)issuance
	CertActive  CertStatus = "active"  // has a valid chain and is served
	CertFailed  CertStatus = "failed"  // issuance failed permanently (see LastError)
	CertExpired CertStatus = "expired"
)

// MaxCertHostnames bounds SANs per certificate.
const MaxCertHostnames = 50

// Certificate is a TLS certificate served by the edge for hostnames in a zone.
type Certificate struct {
	Meta
	ZoneID     string     `json:"zone_id"`
	Hostnames  []string   `json:"hostnames"` // apex, names below it, or "*.<name>"
	Source     CertSource `json:"source"`
	Issuer     string     `json:"issuer,omitempty"` // managed: "devca" | "acme"
	Status     CertStatus `json:"status"`
	ChainPEM   string     `json:"chain_pem,omitempty"` // leaf first
	KeyPEM     string     `json:"key_pem,omitempty"`   // never returned by the API (see Redacted)
	NotBefore  time.Time  `json:"not_before,omitempty"`
	NotAfter   time.Time  `json:"not_after,omitempty"`
	RenewAfter time.Time  `json:"renew_after,omitempty"` // managed: NotAfter - lifetime/3
	SHA256     string     `json:"sha256,omitempty"`      // leaf fingerprint (hex)
	Attempts   int        `json:"attempts"`
	NextTry    time.Time  `json:"next_try,omitempty"`
	LastError  string     `json:"last_error,omitempty"`
}

func (c *Certificate) ScopeID() string { return c.ZoneID }

// Redacted returns a copy without private key material, for API responses.
func (c *Certificate) Redacted() *Certificate {
	cp := *c
	cp.Hostnames = append([]string(nil), c.Hostnames...)
	cp.KeyPEM = ""
	return &cp
}

func (c *Certificate) Validate() error {
	ve := &ValidationError{}
	if c.ZoneID == "" {
		ve.Add("zone_id", "required")
	}
	if len(c.Hostnames) == 0 || len(c.Hostnames) > MaxCertHostnames {
		ve.Add("hostnames", "must list between 1 and %d hostnames", MaxCertHostnames)
	}
	seen := map[string]bool{}
	for i, h := range c.Hostnames {
		f := fmt.Sprintf("hostnames[%d]", i)
		n, err := NormalizeName(h, NameOptions{AllowWildcard: true})
		if err != nil {
			ve.Add(f, "%s", err.Error())
			continue
		}
		if n != h {
			ve.Add(f, "must be canonical (%q)", n)
		}
		if seen[n] {
			ve.Add(f, "duplicate hostname")
		}
		seen[n] = true
	}
	switch c.Source {
	case CertManaged:
		switch c.Issuer {
		case "devca", "acme":
		default:
			ve.Add("issuer", "managed certificates need issuer devca or acme")
		}
	case CertUploaded:
		if c.ChainPEM == "" || c.KeyPEM == "" {
			ve.Add("chain_pem", "uploaded certificates need chain_pem and key_pem")
		}
	default:
		ve.Add("source", "must be managed or uploaded")
	}
	switch c.Status {
	case CertPending, CertFailed:
	case CertActive, CertExpired:
		if c.ChainPEM == "" || c.KeyPEM == "" {
			ve.Add("status", "%s certificate without chain/key", c.Status)
		}
	default:
		ve.Add("status", "unknown status %q", c.Status)
	}
	return ve.Err()
}

// Challenge is system-managed ACME challenge material that the compiler
// publishes to every edge (dns-01 as TXT records, http-01 as HTTP responses).
type Challenge struct {
	Meta
	ZoneID    string    `json:"zone_id"`
	Type      string    `json:"type"`       // "http-01" | "dns-01"
	Name      string    `json:"name"`       // http-01: hostname; dns-01: "_acme-challenge.<host>"
	Token     string    `json:"token"`      // http-01 token (path component)
	Value     string    `json:"value"`      // http-01: key authorization; dns-01: TXT value
	ExpiresAt time.Time `json:"expires_at"` // the compiler drops expired challenges
}

func (c *Challenge) ScopeID() string { return c.ZoneID }

func (c *Challenge) Validate() error {
	ve := &ValidationError{}
	if c.ZoneID == "" {
		ve.Add("zone_id", "required")
	}
	switch c.Type {
	case "http-01":
		if c.Token == "" {
			ve.Add("token", "required for http-01")
		}
	case "dns-01":
	default:
		ve.Add("type", "must be http-01 or dns-01")
	}
	if n, err := NormalizeName(c.Name, NameOptions{AllowUnderscore: true}); err != nil {
		ve.Add("name", "%s", err.Error())
	} else if n != c.Name {
		ve.Add("name", "must be canonical (%q)", n)
	}
	if c.Value == "" {
		ve.Add("value", "required")
	}
	if c.ExpiresAt.IsZero() {
		ve.Add("expires_at", "required")
	}
	return ve.Err()
}
