package model

import "time"

// ZoneStatus is the delegation state of a zone.
type ZoneStatus string

const (
	// ZonePending: created, delegation not (yet) verified. The zone is already
	// served by edge DNS and HTTP so there is no gap when the registrar flips NS.
	ZonePending ZoneStatus = "pending"
	// ZoneActive: the parent zone delegates to exactly the assigned nameservers.
	ZoneActive ZoneStatus = "active"
	// ZoneMoved: was active, delegation went away. Still served; automatic
	// certificate renewal stops.
	ZoneMoved ZoneStatus = "moved"
)

// Zone is a customer domain managed by the platform.
type Zone struct {
	Meta
	Name        string       `json:"name"`        // canonical (lowercase, no trailing dot), >= 2 labels
	Status      ZoneStatus   `json:"status"`      // system-managed
	Nameservers []string     `json:"nameservers"` // assigned at creation; system-managed
	Settings    ZoneSettings `json:"settings"`
	ActivatedAt *time.Time   `json:"activated_at,omitempty"`
	LastCheck   string       `json:"last_check,omitempty"` // human-readable result of the last delegation check
	LastCheckAt *time.Time   `json:"last_check_at,omitempty"`
	// ContentRev is bumped by the control plane whenever anything that is
	// compiled into the zone changes. It is used as the SOA serial.
	ContentRev Rev `json:"content_rev"`
}

func (z *Zone) ScopeID() string { return "" }

func (z *Zone) Validate() error {
	ve := &ValidationError{}
	if n, err := NormalizeName(z.Name, NameOptions{MinLabels: 2}); err != nil {
		ve.Add("name", "%s", err.Error())
	} else if n != z.Name {
		ve.Add("name", "must be canonical (%q)", n)
	}
	switch z.Status {
	case ZonePending, ZoneActive, ZoneMoved:
	default:
		ve.Add("status", "unknown status %q", z.Status)
	}
	ve.Merge("settings", z.Settings.Validate())
	return ve.Err()
}

// SSLMode controls how the edge connects to origins.
type SSLMode string

const (
	SSLOff      SSLMode = "off"      // no HTTPS at the edge for this zone; HTTP to origin
	SSLFlexible SSLMode = "flexible" // HTTPS to the visitor, HTTP to the origin
	SSLFull     SSLMode = "full"     // HTTPS to the origin, certificate not verified
	SSLStrict   SSLMode = "strict"   // HTTPS to the origin, certificate verified
)

// ZoneSettings are typed, per-zone knobs. A new setting is a new field with a
// backward-compatible zero value or a default applied in DefaultZoneSettings.
// PATCH decodes onto a copy of the current settings and re-validates.
type ZoneSettings struct {
	SSLMode          SSLMode `json:"ssl_mode"`
	AlwaysUseHTTPS   bool    `json:"always_use_https"`
	MinTLSVersion    string  `json:"min_tls_version"`   // "1.2" | "1.3"
	AutoCertificates bool    `json:"auto_certificates"` // ensure a managed [apex, *.apex] certificate
	CertIssuer       string  `json:"cert_issuer"`       // "" = platform default | "devca" | "acme"
	WebSockets       bool    `json:"websockets"`
}

// DefaultZoneSettings returns the settings applied to new zones.
func DefaultZoneSettings() ZoneSettings {
	return ZoneSettings{
		SSLMode:          SSLFull,
		AlwaysUseHTTPS:   false,
		MinTLSVersion:    "1.2",
		AutoCertificates: true,
		WebSockets:       true,
	}
}

func (s ZoneSettings) Validate() error {
	ve := &ValidationError{}
	switch s.SSLMode {
	case SSLOff, SSLFlexible, SSLFull, SSLStrict:
	default:
		ve.Add("ssl_mode", "must be one of off, flexible, full, strict")
	}
	switch s.MinTLSVersion {
	case "1.2", "1.3":
	default:
		ve.Add("min_tls_version", "must be \"1.2\" or \"1.3\"")
	}
	switch s.CertIssuer {
	case "", "devca", "acme":
	default:
		ve.Add("cert_issuer", "must be empty, \"devca\" or \"acme\"")
	}
	if s.AlwaysUseHTTPS && s.SSLMode == SSLOff {
		ve.Add("always_use_https", "cannot be enabled when ssl_mode is off")
	}
	return ve.Err()
}
