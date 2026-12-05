package model

import (
	"encoding/json"
	"slices"
	"testing"
	"time"
)

func TestSecurityCacheSettingsValidate(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*ZoneSettings)
		want   []string
	}{
		{"fail closed", func(s *ZoneSettings) { s.Security.FailMode = FailClosed }, nil},
		{"fail mode", func(s *ZoneSettings) { s.Security.FailMode = "drop" }, []string{"security.fail_mode"}},
		{"bot modes", func(s *ZoneSettings) { s.Security.Bot.Mode = BotChallenge }, nil},
		{"bot mode", func(s *ZoneSettings) { s.Security.Bot.Mode = "on" }, []string{"security.bot.mode"}},
		{"bot threshold 1", func(s *ZoneSettings) { s.Security.Bot.Threshold = 1 }, nil},
		{"bot threshold 99", func(s *ZoneSettings) { s.Security.Bot.Threshold = 99 }, nil},
		{"bot threshold 100", func(s *ZoneSettings) { s.Security.Bot.Threshold = 100 }, []string{"security.bot.threshold"}},
		{"bot threshold 0", func(s *ZoneSettings) { s.Security.Bot.Threshold = 0 }, []string{"security.bot.threshold"}},
		{"waf block", func(s *ZoneSettings) { s.Security.WAF.Mode = WAFBlock }, nil},
		{"waf mode", func(s *ZoneSettings) { s.Security.WAF.Mode = "on" }, []string{"security.waf.mode"}},
		{"paranoia 4", func(s *ZoneSettings) { s.Security.WAF.Paranoia = 4 }, nil},
		{"paranoia 5", func(s *ZoneSettings) { s.Security.WAF.Paranoia = 5 }, []string{"security.waf.paranoia"}},
		{"disabled ids", func(s *ZoneSettings) { s.Security.WAF.Disabled = NewRuleIDs("pc-sqli-100", "pc.xss_2") }, nil},
		{"bad disabled id", func(s *ZoneSettings) { s.Security.WAF.Disabled = NewRuleIDs("ok", "Bad ID") }, []string{"security.waf.disabled[0]"}},
		{"too many disabled", func(s *ZoneSettings) {
			ids := make([]string, MaxWAFDisabled+1)
			for i := range ids {
				ids[i] = "r" + string(rune('a'+i/26%26)) + string(rune('a'+i%26)) + string(rune('0'+i/676))
			}
			s.Security.WAF.Disabled = NewRuleIDs(ids...)
		}, []string{"security.waf.disabled"}},
		{"cache sort", func(s *ZoneSettings) { s.Cache.QueryString = CacheQuerySort }, nil},
		{"cache query", func(s *ZoneSettings) { s.Cache.QueryString = "drop" }, []string{"cache.query_string"}},
		{"object size max", func(s *ZoneSettings) { s.Cache.MaxObjectSize = MaxCacheObjectSize }, nil},
		{"object size big", func(s *ZoneSettings) { s.Cache.MaxObjectSize = MaxCacheObjectSize + 1 }, []string{"cache.max_object_size"}},
		{"object size negative", func(s *ZoneSettings) { s.Cache.MaxObjectSize = -1 }, []string{"cache.max_object_size"}},
		{"swr 1d", func(s *ZoneSettings) { s.Cache.StaleWhileRevalidate = MaxStaleWhileRevalidate }, nil},
		{"swr too long", func(s *ZoneSettings) { s.Cache.StaleWhileRevalidate = MaxStaleWhileRevalidate + 1 }, []string{"cache.stale_while_revalidate"}},
		{"swr negative", func(s *ZoneSettings) { s.Cache.StaleWhileRevalidate = -1 }, []string{"cache.stale_while_revalidate"}},
		{"sie 7d", func(s *ZoneSettings) { s.Cache.StaleIfError = MaxStaleIfError }, nil},
		{"sie too long", func(s *ZoneSettings) { s.Cache.StaleIfError = MaxStaleIfError + Duration(time.Second) }, []string{"cache.stale_if_error"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := DefaultZoneSettings()
			tc.mutate(&s)
			checkFields(t, s.Validate(), tc.want...)
		})
	}
}

func TestZoneSettingsNormalize(t *testing.T) {
	d := DefaultZoneSettings()
	n := d
	n.Normalize()
	if n != d {
		t.Errorf("Normalize changed the defaults:\n%+v\n%+v", n, d)
	}
	if !d.Cache.Enabled || d.Cache.MaxObjectSize != 32<<20 || d.Security.Bot.Threshold != 30 || d.Security.WAF.Paranoia != 1 {
		t.Errorf("unexpected defaults %+v", d)
	}

	// A zone stored before the security and cache settings existed.
	var old ZoneSettings
	if err := json.Unmarshal([]byte(`{"ssl_mode":"full","min_tls_version":"1.2","auto_certificates":true}`), &old); err != nil {
		t.Fatal(err)
	}
	checkFields(t, old.Validate(), "cache.max_object_size", "cache.query_string",
		"security.bot.mode", "security.bot.threshold", "security.fail_mode", "security.waf.mode", "security.waf.paranoia")
	old.Normalize()
	checkFields(t, old.Validate())
	if old.Security != d.Security {
		t.Errorf("old zone security = %+v, want the defaults", old.Security)
	}
	if old.Cache.Enabled {
		t.Error("old zones must keep caching off until enabled explicitly")
	}
	if old.Cache.MaxObjectSize != d.Cache.MaxObjectSize || old.Cache.QueryString != CacheQueryInclude {
		t.Errorf("old zone cache = %+v", old.Cache)
	}

	// Disabled IDs are trimmed, sorted and de-duplicated.
	var s ZoneSettings
	if err := json.Unmarshal([]byte(`{"security":{"waf":{"disabled":["b"," a","b","a"]}}}`), &s); err != nil {
		t.Fatal(err)
	}
	s.Normalize()
	if got := s.Security.WAF.Disabled.IDs(); !slices.Equal(got, []string{"a", "b"}) {
		t.Errorf("disabled = %q", got)
	}
}

func TestRuleIDsJSON(t *testing.T) {
	var s WAFSettings
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != `{"mode":"","paranoia":0,"disabled":[]}` {
		t.Errorf("zero = %s", b)
	}
	for _, in := range []string{`{"disabled":null}`, `{"disabled":[]}`} {
		var w WAFSettings
		if err := json.Unmarshal([]byte(in), &w); err != nil || w.Disabled != (RuleIDs{}) || w.Disabled.Len() != 0 {
			t.Errorf("%s: %v %+v", in, err, w)
		}
	}
	var w WAFSettings
	if err := json.Unmarshal([]byte(`{"disabled":"x"}`), &w); err == nil {
		t.Error("a non-array must not decode")
	}
	if NewRuleIDs("b", "a", "b") != NewRuleIDs("a", "b") {
		t.Error("RuleIDs must compare canonically")
	}
}
