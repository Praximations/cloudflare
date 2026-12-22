package model

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestHSTSSettingsValidate(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*ZoneSettings)
		want   []string
		msg    string // a message one of the errors must contain
	}{
		{"defaults", func(*ZoneSettings) {}, nil, ""},
		{"enabled", func(s *ZoneSettings) { s.HSTS.Enabled = true }, nil, ""},
		{"max_age 0", func(s *ZoneSettings) { s.HSTS = HSTSSettings{Enabled: true} }, nil, ""},
		{"max_age two years", func(s *ZoneSettings) { s.HSTS = HSTSSettings{Enabled: true, MaxAge: 63072000} }, nil, ""},
		{"max_age negative", func(s *ZoneSettings) { s.HSTS = HSTSSettings{Enabled: true, MaxAge: -1} },
			[]string{"hsts.max_age"}, "must be between 0 and 63072000 seconds (two years)"},
		{"max_age above two years", func(s *ZoneSettings) { s.HSTS.MaxAge = 63072001 },
			[]string{"hsts.max_age"}, "must be between 0 and 63072000 seconds (two years)"},
		{"disabled but invalid", func(s *ZoneSettings) { s.HSTS = HSTSSettings{MaxAge: -5} }, []string{"hsts.max_age"}, ""},
		{"preload without include_subdomains", func(s *ZoneSettings) {
			s.HSTS = HSTSSettings{Enabled: true, MaxAge: 31536000, Preload: true}
		}, []string{"hsts.preload"}, "needs include_subdomains: the browser preload list covers every subdomain"},
		{"preload with a day", func(s *ZoneSettings) {
			s.HSTS = HSTSSettings{Enabled: true, MaxAge: 86400, IncludeSubdomains: true, Preload: true}
		}, []string{"hsts.preload"}, "needs max_age of at least 31536000 seconds (one year)"},
		{"preload just under a year", func(s *ZoneSettings) {
			s.HSTS = HSTSSettings{Enabled: true, MaxAge: 31535999, IncludeSubdomains: true, Preload: true}
		}, []string{"hsts.preload"}, ""},
		{"preload valid", func(s *ZoneSettings) {
			s.HSTS = HSTSSettings{Enabled: true, MaxAge: 31536000, IncludeSubdomains: true, Preload: true}
		}, nil, ""},
		{"include_subdomains", func(s *ZoneSettings) {
			s.HSTS = HSTSSettings{Enabled: true, MaxAge: 300, IncludeSubdomains: true}
		}, nil, ""},
		{"enabled with ssl_mode off", func(s *ZoneSettings) {
			s.SSLMode = SSLOff
			s.HSTS.Enabled = true
		}, []string{"hsts.enabled"}, "cannot be enabled when ssl_mode is off"},
		{"disabled with ssl_mode off", func(s *ZoneSettings) {
			s.SSLMode = SSLOff
			s.HSTS = HSTSSettings{MaxAge: 300, IncludeSubdomains: true}
		}, nil, ""},
		{"flexible", func(s *ZoneSettings) {
			s.SSLMode = SSLFlexible
			s.HSTS.Enabled = true
		}, nil, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := DefaultZoneSettings()
			tc.mutate(&s)
			err := s.Validate()
			checkFields(t, err, tc.want...)
			if tc.msg == "" {
				return
			}
			var ve *ValidationError
			if !errors.As(err, &ve) {
				t.Fatalf("%v", err)
			}
			for _, fe := range ve.Errors {
				if fe.Message == tc.msg {
					return
				}
			}
			t.Fatalf("no error says %q: %v", tc.msg, err)
		})
	}
	// Both preload rules at once.
	s := DefaultZoneSettings()
	s.HSTS = HSTSSettings{Enabled: true, MaxAge: 60, Preload: true}
	if err := s.Validate(); err == nil || strings.Count(err.Error(), "hsts.preload") != 2 {
		t.Fatalf("both preload rules: %v", err)
	}
}

func TestHSTSNormalize(t *testing.T) {
	d := DefaultZoneSettings()
	if d.HSTS != (HSTSSettings{MaxAge: DefaultHSTSMaxAge}) || DefaultHSTSMaxAge != 31536000 {
		t.Fatalf("default hsts %+v", d.HSTS)
	}
	n := d
	n.Normalize()
	if n != d {
		t.Fatalf("Normalize changed the defaults: %+v", n.HSTS)
	}

	// The zero value (a zone stored before the setting existed) becomes the
	// default: enabling it later without a max_age gives one year, never
	// max-age=0.
	var z ZoneSettings
	z.HSTS.normalize()
	if z.HSTS != (HSTSSettings{MaxAge: 31536000}) {
		t.Fatalf("zero value normalises to %+v", z.HSTS)
	}
	// An explicit withdrawal (enabled, max_age 0) is kept.
	w := HSTSSettings{Enabled: true}
	w.normalize()
	if w != (HSTSSettings{Enabled: true}) {
		t.Fatalf("withdrawal normalised to %+v", w)
	}
	// A disabled policy with max_age 0 is the zero value: it cannot be
	// stored as such and reads as never set (documented: a withdrawal is a
	// single write of {"enabled":true,"max_age":0}).
	off := HSTSSettings{Enabled: false, MaxAge: 0}
	off.normalize()
	if off.MaxAge != DefaultHSTSMaxAge {
		t.Fatalf("disabled max_age 0 normalised to %+v", off)
	}
	// Any other value is left alone.
	for _, h := range []HSTSSettings{{MaxAge: 60}, {IncludeSubdomains: true}, {Enabled: true, MaxAge: 5}} {
		got := h
		got.normalize()
		if got != h {
			t.Fatalf("%+v normalised to %+v", h, got)
		}
	}

	// A zone stored at 80e418e (no hsts key) is valid before and after
	// Normalize (as far as HSTS goes) and reads as disabled with one year.
	raw := `{"ssl_mode":"full","always_use_https":false,"min_tls_version":"1.2","auto_certificates":true,"cert_issuer":"",` +
		`"websockets":true,"security":{"fail_mode":"open","bot":{"mode":"off","threshold":30},` +
		`"waf":{"mode":"off","paranoia":1,"disabled":[]}},"cache":{"enabled":true,"max_object_size":33554432,` +
		`"query_string":"include","stale_while_revalidate":"0s","stale_if_error":"0s"}}`
	var old ZoneSettings
	if err := json.Unmarshal([]byte(raw), &old); err != nil {
		t.Fatal(err)
	}
	checkFields(t, old.Validate())
	old.Normalize()
	checkFields(t, old.Validate())
	if old.HSTS != (HSTSSettings{MaxAge: DefaultHSTSMaxAge}) {
		t.Fatalf("old zone hsts %+v", old.HSTS)
	}
	// PATCH decodes onto the normalised settings: enabling alone keeps the
	// default max_age.
	if err := json.Unmarshal([]byte(`{"hsts":{"enabled":true}}`), &old); err != nil {
		t.Fatal(err)
	}
	if old.HSTS != (HSTSSettings{Enabled: true, MaxAge: 31536000}) {
		t.Fatalf("enable onto an old zone: %+v", old.HSTS)
	}

	// The JSON shape of the setting.
	b, err := json.Marshal(DefaultZoneSettings())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"websockets":true,"hsts":{"enabled":false,"max_age":31536000,"include_subdomains":false,"preload":false},"security":`) {
		t.Fatalf("settings JSON %s", b)
	}
}
