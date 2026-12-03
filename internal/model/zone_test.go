package model

import "testing"

func TestDefaultZoneSettingsAreValid(t *testing.T) {
	s := DefaultZoneSettings()
	checkFields(t, s.Validate())
	if s.SSLMode != SSLFull || s.MinTLSVersion != "1.2" || !s.AutoCertificates || !s.WebSockets || s.AlwaysUseHTTPS {
		t.Errorf("unexpected defaults: %+v", s)
	}
}

func TestZoneSettingsValidate(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*ZoneSettings)
		want   []string
	}{
		{"defaults", func(*ZoneSettings) {}, nil},
		{"ssl off", func(s *ZoneSettings) { s.SSLMode = SSLOff }, nil},
		{"ssl flexible", func(s *ZoneSettings) { s.SSLMode = SSLFlexible }, nil},
		{"ssl strict", func(s *ZoneSettings) { s.SSLMode = SSLStrict }, nil},
		{"ssl empty", func(s *ZoneSettings) { s.SSLMode = "" }, []string{"ssl_mode"}},
		{"ssl unknown", func(s *ZoneSettings) { s.SSLMode = "FULL" }, []string{"ssl_mode"}},
		{"tls 1.3", func(s *ZoneSettings) { s.MinTLSVersion = "1.3" }, nil},
		{"tls 1.1", func(s *ZoneSettings) { s.MinTLSVersion = "1.1" }, []string{"min_tls_version"}},
		{"tls empty", func(s *ZoneSettings) { s.MinTLSVersion = "" }, []string{"min_tls_version"}},
		{"issuer devca", func(s *ZoneSettings) { s.CertIssuer = "devca" }, nil},
		{"issuer acme", func(s *ZoneSettings) { s.CertIssuer = "acme" }, nil},
		{"issuer unknown", func(s *ZoneSettings) { s.CertIssuer = "letsencrypt" }, []string{"cert_issuer"}},
		{"always https", func(s *ZoneSettings) { s.AlwaysUseHTTPS = true }, nil},
		{"always https flexible", func(s *ZoneSettings) { s.AlwaysUseHTTPS, s.SSLMode = true, SSLFlexible }, nil},
		{"always https with ssl off", func(s *ZoneSettings) { s.AlwaysUseHTTPS, s.SSLMode = true, SSLOff }, []string{"always_use_https"}},
		{"several", func(s *ZoneSettings) { s.SSLMode, s.MinTLSVersion, s.CertIssuer = "x", "x", "x" },
			[]string{"cert_issuer", "min_tls_version", "ssl_mode"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := DefaultZoneSettings()
			tc.mutate(&s)
			checkFields(t, s.Validate(), tc.want...)
		})
	}
}

func TestZoneValidate(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Zone)
		want   []string
	}{
		{"valid", func(*Zone) {}, nil},
		{"active", func(z *Zone) { z.Status = ZoneActive }, nil},
		{"moved", func(z *Zone) { z.Status = ZoneMoved }, nil},
		{"deep name", func(z *Zone) { z.Name = "a.b.example.co.uk" }, nil},
		{"non-canonical name", func(z *Zone) { z.Name = "Example.com" }, []string{"name"}},
		{"trailing dot", func(z *Zone) { z.Name = "example.com." }, []string{"name"}},
		{"single label", func(z *Zone) { z.Name = "com" }, []string{"name"}},
		{"wildcard", func(z *Zone) { z.Name = "*.example.com" }, []string{"name"}},
		{"underscore", func(z *Zone) { z.Name = "_x.example.com" }, []string{"name"}},
		{"empty name", func(z *Zone) { z.Name = "" }, []string{"name"}},
		{"empty status", func(z *Zone) { z.Status = "" }, []string{"status"}},
		{"unknown status", func(z *Zone) { z.Status = "deleted" }, []string{"status"}},
		{"bad settings are prefixed", func(z *Zone) { z.Settings.SSLMode = "nope" }, []string{"settings.ssl_mode"}},
		{"https with ssl off", func(z *Zone) { z.Settings.SSLMode, z.Settings.AlwaysUseHTTPS = SSLOff, true },
			[]string{"settings.always_use_https"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			z := Zone{Name: "example.com", Status: ZonePending, Settings: DefaultZoneSettings()}
			tc.mutate(&z)
			checkFields(t, z.Validate(), tc.want...)
		})
	}
	if (&Zone{}).ScopeID() != "" {
		t.Error("zones are global")
	}
}
