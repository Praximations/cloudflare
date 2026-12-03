package model

import (
	"strings"
	"testing"
)

func TestCanonicalContent(t *testing.T) {
	q := func(s string) string { return `"` + s + `"` }
	a255, a45 := strings.Repeat("a", 255), strings.Repeat("a", 45)
	tests := []struct {
		name    string
		typ     RecordType
		in      string
		want    string
		wantErr string // substring; "" means success
	}{
		// A / AAAA
		{"A", TypeA, "192.0.2.1", "192.0.2.1", ""},
		{"A trimmed", TypeA, "  192.0.2.1\t", "192.0.2.1", ""},
		{"A trailing comment", TypeA, "192.0.2.1 ; note", "192.0.2.1", ""},
		{"A with IPv6", TypeA, "2001:db8::1", "", "invalid A content"},
		{"A with mapped IPv6", TypeA, "::ffff:192.0.2.1", "", "invalid A content"},
		{"A out of range", TypeA, "256.0.0.1", "", "invalid A content"},
		{"A leading zero", TypeA, "192.0.2.01", "", "invalid A content"},
		{"A hostname", TypeA, "example.com", "", "invalid A content"},
		{"A two addresses", TypeA, "192.0.2.1 192.0.2.2", "", "invalid A content"},
		{"AAAA", TypeAAAA, "2001:db8::1", "2001:db8::1", ""},
		{"AAAA compressed and lowercased", TypeAAAA, "2001:0DB8:0000:0000:0000:0000:0000:0001", "2001:db8::1", ""},
		{"AAAA loopback", TypeAAAA, "::1", "::1", ""},
		{"AAAA with IPv4", TypeAAAA, "192.0.2.1", "", "invalid AAAA content"},
		{"AAAA with mapped IPv4", TypeAAAA, "::ffff:192.0.2.1", "", "must be an IPv6 address"},
		{"AAAA garbage", TypeAAAA, "2001:db8::zz", "", "invalid AAAA content"},

		// Names in RDATA are made absolute and lowercased.
		{"CNAME relative", TypeCNAME, "Target.Example.COM", "target.example.com.", ""},
		{"CNAME absolute", TypeCNAME, "target.example.com.", "target.example.com.", ""},
		{"CNAME two names", TypeCNAME, "a.example b.example", "", "invalid CNAME content"},
		{"NS", TypeNS, "NS1.Example.net", "ns1.example.net.", ""},
		{"MX", TypeMX, "10 Mail.Example.com", "10 mail.example.com.", ""},
		{"MX null", TypeMX, "0 .", "0 .", ""},
		{"MX without preference", TypeMX, "mail.example.com", "", "invalid MX content"},
		{"MX preference overflow", TypeMX, "70000 mail.example.com", "", "invalid MX content"},
		{"SRV", TypeSRV, "10 5 5060 SIP.Example.com", "10 5 5060 sip.example.com.", ""},
		{"SRV missing port", TypeSRV, "10 5 sip.example.com", "", "invalid SRV content"},

		// CAA: tag lowercased, value case preserved and always quoted.
		{"CAA", TypeCAA, `0 issue "letsencrypt.org"`, `0 issue "letsencrypt.org"`, ""},
		{"CAA tag case", TypeCAA, `0 ISSUE "LetsEncrypt.org"`, `0 issue "LetsEncrypt.org"`, ""},
		{"CAA unquoted value", TypeCAA, `0 issuewild letsencrypt.org`, `0 issuewild "letsencrypt.org"`, ""},
		{"CAA critical flag", TypeCAA, `128 iodef "mailto:sec@example.com"`, `128 iodef "mailto:sec@example.com"`, ""},
		{"CAA missing value", TypeCAA, `0 issue`, "", "invalid CAA content"},

		// TXT: unquoted input is one literal string.
		{"TXT plain", TypeTXT, "hello world", q("hello world"), ""},
		{"TXT spf", TypeTXT, "v=spf1 include:_spf.example.com ~all", q("v=spf1 include:_spf.example.com ~all"), ""},
		{"TXT escapes quotes and backslashes", TypeTXT, `say "hi" \o/`, q(`say \"hi\" \\o/`), ""},
		{"TXT literal escape sequence", TypeTXT, `\065`, q(`\\065`), ""},
		{"TXT semicolon is literal", TypeTXT, "a;b ; c", q("a;b ; c"), ""},
		{"TXT non-ascii", TypeTXT, "héllo", q(`h\195\169llo`), ""},
		{"TXT newline", TypeTXT, "a\nb", q(`a\010b`), ""},
		{"TXT 255 bytes", TypeTXT, a255, q(a255), ""},
		{"TXT 300 bytes chunked", TypeTXT, a255 + a45, q(a255) + " " + q(a45), ""},
		{"TXT 510 bytes chunked", TypeTXT, a255 + a255, q(a255) + " " + q(a255), ""},
		{"TXT chunking counts raw bytes", TypeTXT, "x" + strings.Repeat(`"`, 255), q("x"+strings.Repeat(`\"`, 254)) + " " + q(`\"`), ""},
		{"TXT leading quote means presentation", TypeTXT, `""""`, `"" ""`, ""},
		// TXT: quoted input is presentation format.
		{"TXT quoted", TypeTXT, `"hello"`, `"hello"`, ""},
		{"TXT quoted multi", TypeTXT, `"a" "b c"`, `"a" "b c"`, ""},
		{"TXT quoted then bare", TypeTXT, `"a" b`, `"a" "b"`, ""},
		{"TXT quoted escapes", TypeTXT, `"\065\"x"`, `"A\"x"`, ""},
		{"TXT quoted empty", TypeTXT, `""`, `""`, ""},
		{"TXT quoted long split", TypeTXT, q(a255 + a45), q(a255) + " " + q(a45), ""},
		{"TXT unterminated quote", TypeTXT, `"abc`, "", "invalid TXT content"},

		// Limits and empty input.
		{"empty", TypeA, "", "", "content is empty"},
		{"blank", TypeTXT, "   ", "", "content is empty"},
		{"input too long", TypeTXT, strings.Repeat("a", 4097), "", "longer than 4096"},
		{"TXT near limit", TypeTXT, strings.Repeat("a", 4000), "", ""},
		{"TXT canonical too long", TypeTXT, strings.Repeat("a", 4090), "", "canonical form"},
		{"TXT escapes overflow limit", TypeTXT, strings.Repeat("é", 1000), "", "canonical form"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := CanonicalContent(tc.typ, tc.in)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("CanonicalContent(%s, %.40q) = %.60q, %v; want error containing %q", tc.typ, tc.in, got, err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("CanonicalContent(%s, %.40q): %v", tc.typ, tc.in, err)
			}
			if tc.want != "" && got != tc.want {
				t.Fatalf("CanonicalContent(%s, %.40q) = %q, want %q", tc.typ, tc.in, got, tc.want)
			}
			// Canonical content must be accepted again unchanged; Validate relies on it.
			if again, err := CanonicalContent(tc.typ, got); err != nil || again != got {
				t.Errorf("not idempotent: %.60q -> %.60q, %v", got, again, err)
			}
		})
	}
}

func TestRecordTypes(t *testing.T) {
	proxiable := map[RecordType]bool{TypeA: true, TypeAAAA: true, TypeCNAME: true}
	for _, typ := range SupportedRecordTypes {
		if !typ.supported() {
			t.Errorf("%s not supported", typ)
		}
		if typ.Proxiable() != proxiable[typ] {
			t.Errorf("%s.Proxiable() = %v", typ, typ.Proxiable())
		}
	}
	for _, typ := range []RecordType{"", "a", "PTR", "SOA", "ANY"} {
		if typ.supported() {
			t.Errorf("%q should not be supported", typ)
		}
	}
}

func TestRecordEffectiveTTL(t *testing.T) {
	for ttl, want := range map[uint32]uint32{0: DefaultTTL, 30: 30, 3600: 3600} {
		r := &Record{TTL: ttl}
		if got := r.EffectiveTTL(); got != want {
			t.Errorf("EffectiveTTL(%d) = %d, want %d", ttl, got, want)
		}
	}
	if (&Record{ZoneID: "zn_a"}).ScopeID() != "zn_a" {
		t.Error("ScopeID should be the zone ID")
	}
}

func TestRecordNormalize(t *testing.T) {
	const apex = "example.com"
	tests := []struct {
		name      string
		in        Record
		want      Record // Name, Type, Content checked
		wantField string // "" means success
	}{
		{"apex A", Record{Name: "@", Type: "a", Content: " 192.0.2.1 "},
			Record{Name: apex, Type: TypeA, Content: "192.0.2.1"}, ""},
		{"relative CNAME", Record{Name: "WWW", Type: " cname ", Content: "Target.Example.net"},
			Record{Name: "www.example.com", Type: TypeCNAME, Content: "target.example.net."}, ""},
		{"absolute wildcard TXT", Record{Name: "*.Example.com.", Type: "TXT", Content: "x"},
			Record{Name: "*.example.com", Type: TypeTXT, Content: `"x"`}, ""},
		{"underscore name", Record{Name: "_dmarc", Type: "TXT", Content: "v=DMARC1; p=none"},
			Record{Name: "_dmarc.example.com", Type: TypeTXT, Content: `"v=DMARC1; p=none"`}, ""},
		{"bad name", Record{Name: "bad name", Type: "A", Content: "192.0.2.1"}, Record{}, "name"},
		{"inner wildcard", Record{Name: "a.*", Type: "A", Content: "192.0.2.1"}, Record{}, "name"},
		{"unsupported type", Record{Name: "@", Type: "SOA", Content: "x"}, Record{}, "type"},
		{"empty type", Record{Name: "@", Content: "192.0.2.1"}, Record{}, "type"},
		{"bad content", Record{Name: "@", Type: "A", Content: "::1"}, Record{}, "content"},
		{"AAAA with IPv4", Record{Name: "@", Type: "AAAA", Content: "192.0.2.1"}, Record{}, "content"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := tc.in
			r.ZoneID = "zn_a"
			err := r.Normalize(apex)
			if tc.wantField != "" {
				checkFields(t, err, tc.wantField)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if r.Name != tc.want.Name || r.Type != tc.want.Type || r.Content != tc.want.Content {
				t.Fatalf("got %q %q %q, want %q %q %q", r.Name, r.Type, r.Content, tc.want.Name, tc.want.Type, tc.want.Content)
			}
			checkFields(t, r.Validate())
		})
	}
}

func TestRecordValidate(t *testing.T) {
	base := func() Record {
		return Record{ZoneID: "zn_a", Name: "www.example.com", Type: TypeA, Content: "192.0.2.1"}
	}
	tests := []struct {
		name   string
		mutate func(*Record)
		want   []string
	}{
		{"valid", func(*Record) {}, nil},
		{"missing zone", func(r *Record) { r.ZoneID = "" }, []string{"zone_id"}},
		{"non-canonical name", func(r *Record) { r.Name = "WWW.example.com" }, []string{"name"}},
		{"trailing dot name", func(r *Record) { r.Name = "www.example.com." }, []string{"name"}},
		{"invalid name", func(r *Record) { r.Name = "a..b" }, []string{"name"}},
		{"unsupported type", func(r *Record) { r.Type = "PTR" }, []string{"type"}},
		{"lowercase type", func(r *Record) { r.Type = "a" }, []string{"type"}},
		{"invalid content", func(r *Record) { r.Content = "nope" }, []string{"content"}},
		{"non-canonical content", func(r *Record) { r.Type, r.Content = TypeCNAME, "Target.example.com" }, []string{"content"}},
		{"unquoted TXT content", func(r *Record) { r.Type, r.Content = TypeTXT, "hello" }, []string{"content"}},
		{"canonical TXT content", func(r *Record) { r.Type, r.Content = TypeTXT, `"hello"` }, nil},
		{"ttl auto", func(r *Record) { r.TTL = 0 }, nil},
		{"ttl min", func(r *Record) { r.TTL = MinTTL }, nil},
		{"ttl max", func(r *Record) { r.TTL = MaxTTL }, nil},
		{"ttl below min", func(r *Record) { r.TTL = MinTTL - 1 }, []string{"ttl"}},
		{"ttl above max", func(r *Record) { r.TTL = MaxTTL + 1 }, []string{"ttl"}},
		{"proxied A", func(r *Record) { r.Proxied = true }, nil},
		{"proxied AAAA", func(r *Record) { r.Proxied, r.Type, r.Content = true, TypeAAAA, "2001:db8::1" }, nil},
		{"proxied CNAME", func(r *Record) { r.Proxied, r.Type, r.Content = true, TypeCNAME, "origin.example.net." }, nil},
		{"proxied TXT", func(r *Record) { r.Proxied, r.Type, r.Content = true, TypeTXT, `"x"` }, []string{"proxied"}},
		{"proxied MX", func(r *Record) { r.Proxied, r.Type, r.Content = true, TypeMX, "10 mx.example.com." }, []string{"proxied"}},
		{"comment at limit", func(r *Record) { r.Comment = strings.Repeat("c", 255) }, nil},
		{"comment too long", func(r *Record) { r.Comment = strings.Repeat("c", 256) }, []string{"comment"}},
		{"several errors", func(r *Record) { r.ZoneID, r.TTL, r.Comment = "", 1, strings.Repeat("c", 300) },
			[]string{"comment", "ttl", "zone_id"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := base()
			tc.mutate(&r)
			checkFields(t, r.Validate(), tc.want...)
		})
	}
}
