package model

import (
	"strings"
	"testing"
)

func TestNormalizeName(t *testing.T) {
	label := func(n int) string { return strings.Repeat("a", n) }
	// 63+1+63+1+63+1+61 = 253 bytes.
	name253 := label(63) + "." + label(63) + "." + label(63) + "." + label(61)
	name254 := label(63) + "." + label(63) + "." + label(63) + "." + label(62)

	wild := NameOptions{AllowWildcard: true}
	under := NameOptions{AllowUnderscore: true}
	zone := NameOptions{MinLabels: 2}
	tests := []struct {
		name    string
		in      string
		opts    NameOptions
		want    string
		wantErr string // substring; "" means success
	}{
		{"canonical", "example.com", NameOptions{}, "example.com", ""},
		{"case and trailing dot", "Example.COM.", NameOptions{}, "example.com", ""},
		{"surrounding space", "  www.example.com \t", NameOptions{}, "www.example.com", ""},
		{"digits and hyphen", "a-1.x2.example", NameOptions{}, "a-1.x2.example", ""},
		{"a-label", "xn--bcher-kva.example", NameOptions{}, "xn--bcher-kva.example", ""},
		{"single label", "localhost", NameOptions{}, "localhost", ""},
		{"empty", "", NameOptions{}, "", "empty"},
		{"only spaces", "   ", NameOptions{}, "", "empty"},
		{"only dot", ".", NameOptions{}, "", "empty"},
		{"two trailing dots", "example.com..", NameOptions{}, "", "empty label"},
		{"leading dot", ".example.com", NameOptions{}, "", "empty label"},
		{"inner empty label", "a..example.com", NameOptions{}, "", "empty label"},
		{"too few labels", "com", zone, "", "too few labels"},
		{"min labels met", "example.com", zone, "example.com", ""},
		{"min labels 3", "a.b", NameOptions{MinLabels: 3}, "", "too few labels"},
		{"label 63", label(63) + ".com", NameOptions{}, label(63) + ".com", ""},
		{"label 64", label(64) + ".com", NameOptions{}, "", "label longer than 63"},
		{"name 253", name253, NameOptions{}, name253, ""},
		{"name 253 with trailing dot", name253 + ".", NameOptions{}, name253, ""},
		{"name 254", name254, NameOptions{}, "", "longer than 253"},
		{"leading hyphen", "-a.example.com", NameOptions{}, "", "start or end with '-'"},
		{"trailing hyphen", "a-.example.com", NameOptions{}, "", "start or end with '-'"},
		{"space inside", "exa mple.com", NameOptions{}, "", "invalid character"},
		{"at sign", "ex@mple.com", NameOptions{}, "", "invalid character"},
		{"non-ascii", "bücher.de", NameOptions{}, "", "invalid character"},
		{"slash", "a/b.com", NameOptions{}, "", "invalid character"},
		{"underscore not allowed", "_dmarc.example.com", NameOptions{}, "", "invalid character"},
		{"underscore allowed", "_dmarc.example.com", under, "_dmarc.example.com", ""},
		{"service labels", "_sip._TCP.example.com", under, "_sip._tcp.example.com", ""},
		{"wildcard not allowed", "*.example.com", NameOptions{}, "", "wildcard is not allowed"},
		{"wildcard allowed", "*.Example.com", wild, "*.example.com", ""},
		{"bare wildcard", "*", wild, "", "bare wildcard"},
		{"inner wildcard", "a.*.example.com", wild, "", "leftmost"},
		{"double wildcard", "*.*.example.com", wild, "", "leftmost"},
		{"partial wildcard", "*foo.example.com", wild, "", "invalid character"},
		{"wildcard with underscore", "*._tcp.example.com", NameOptions{AllowWildcard: true, AllowUnderscore: true}, "*._tcp.example.com", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := NormalizeName(tc.in, tc.opts)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("NormalizeName(%q) = %q, %v; want error containing %q", tc.in, got, err, tc.wantErr)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("NormalizeName(%q) = %q, %v; want %q", tc.in, got, err, tc.want)
			}
			// Normalising a canonical name is the identity.
			if again, err := NormalizeName(got, tc.opts); err != nil || again != got {
				t.Errorf("not idempotent: %q -> %q, %v", got, again, err)
			}
		})
	}
}

func TestInZone(t *testing.T) {
	tests := []struct {
		name, apex string
		want       bool
	}{
		{"example.com", "example.com", true},
		{"www.example.com", "example.com", true},
		{"a.b.example.com", "example.com", true},
		{"*.example.com", "example.com", true},
		{"wwwexample.com", "example.com", false},
		{"example.com", "www.example.com", false},
		{"example.co", "example.com", false},
		{"example.com.evil", "example.com", false},
	}
	for _, tc := range tests {
		if got := InZone(tc.name, tc.apex); got != tc.want {
			t.Errorf("InZone(%q, %q) = %v, want %v", tc.name, tc.apex, got, tc.want)
		}
	}
}

func TestIsWildcard(t *testing.T) {
	for in, want := range map[string]bool{
		"*.example.com": true,
		"*":             false,
		"*a.example":    false,
		"example.com":   false,
		"a.*.example":   false,
	} {
		if got := IsWildcard(in); got != want {
			t.Errorf("IsWildcard(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestRelativeToAbsolute(t *testing.T) {
	const apex = "example.com"
	tests := []struct {
		in, want string
	}{
		{"@", apex},
		{"", apex},
		{"  ", apex},
		{"www", "www.example.com"},
		{" WWW ", "www.example.com"},
		{"a.b", "a.b.example.com"},
		{"*", "*.example.com"},
		{"_acme-challenge", "_acme-challenge.example.com"},
		{"example.com", apex},
		{"Example.COM.", apex},
		{"www.example.com", "www.example.com"},
		{"WWW.Example.com.", "www.example.com"},
		// Names outside the zone are treated as relative (documented behaviour).
		{"www.other.org", "www.other.org.example.com"},
		{"notexample.com", "notexample.com.example.com"},
	}
	for _, tc := range tests {
		if got := RelativeToAbsolute(tc.in, apex); got != tc.want {
			t.Errorf("RelativeToAbsolute(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
