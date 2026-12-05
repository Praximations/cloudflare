package model

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestNormalizeListItemsIP(t *testing.T) {
	got, err := NormalizeListItems(ListKindIP, []string{
		"10.1.2.3/8", " 192.0.2.1 ", "192.0.2.1/32", "::ffff:198.51.100.7", "::ffff:198.51.100.0/120",
		"2001:db8::1/64", "2001:db8::/128", "10.0.0.0/8",
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"10.0.0.0/8", "192.0.2.1", "198.51.100.0/24", "198.51.100.7", "2001:db8::/64", "2001:db8::"}
	if !slices.Equal(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}
}

func TestNormalizeListItemsErrors(t *testing.T) {
	tests := []struct {
		name  string
		kind  string
		items []string
		want  []string
	}{
		{"bad ip", ListKindIP, []string{"192.0.2.1", "nope"}, []string{"items[1]"}},
		{"empty ip", ListKindIP, []string{" "}, []string{"items[0]"}},
		{"ip with zone", ListKindIP, []string{"fe80::1%eth0"}, []string{"items[0]"}},
		{"bad prefix", ListKindIP, []string{"192.0.2.0/33"}, []string{"items[0]"}},
		{"short mapped prefix", ListKindIP, []string{"::ffff:0:0/95"}, []string{"items[0]"}},
		{"empty string", ListKindString, []string{"a", ""}, []string{"items[1]"}},
		{"long string", ListKindString, []string{strings.Repeat("x", MaxListItemLen+1)}, []string{"items[0]"}},
		{"invalid utf8", ListKindString, []string{"\xff"}, []string{"items[0]"}},
		{"too many", ListKindString, make([]string, MaxListItems+1), []string{"items"}},
		{"unknown kind", "asn", []string{"1"}, []string{"kind"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NormalizeListItems(tc.kind, tc.items)
			checkFields(t, err, tc.want...)
		})
	}
}

func TestNormalizeListItemsBounds(t *testing.T) {
	// At most 20 item errors are reported.
	bad := make([]string, 50)
	for i := range bad {
		bad[i] = "x"
	}
	_, err := NormalizeListItems(ListKindIP, bad)
	if n := len(err.(*ValidationError).Errors); n != 20 {
		t.Errorf("%d errors reported, want 20", n)
	}
	// Total size of string items.
	big := make([]string, MaxListBytes/MaxListItemLen+1)
	for i := range big {
		big[i] = fmt.Sprintf("%0*d", MaxListItemLen, i)
	}
	_, err = NormalizeListItems(ListKindString, big)
	checkFields(t, err, "items")

	// Strings are kept exactly (case-sensitive), sorted and de-duplicated.
	got, err := NormalizeListItems(ListKindString, []string{"b", "B", "a", "b", " a"})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{" a", "B", "a", "b"}; !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestListValidate(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*List)
		want   []string
	}{
		{"valid", func(*List) {}, nil},
		{"empty items", func(l *List) { l.Items = nil }, nil},
		{"no name", func(l *List) { l.Name = "" }, []string{"name"}},
		{"name with dash", func(l *List) { l.Name = "bad-ips" }, []string{"name"}},
		{"name starting with digit", func(l *List) { l.Name = "1ips" }, []string{"name"}},
		{"uppercase name", func(l *List) { l.Name = "Ips" }, []string{"name"}},
		{"name too long", func(l *List) { l.Name = "a" + strings.Repeat("b", 64) }, []string{"name"}},
		{"bad kind", func(l *List) { l.Kind = "asn" }, []string{"kind"}},
		{"long description", func(l *List) { l.Description = strings.Repeat("d", MaxListDescription+1) }, []string{"description"}},
		{"bad item", func(l *List) { l.Items = append(l.Items, "300.1.1.1") }, []string{"items[2]"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			l := List{Name: "bad_ips", Kind: ListKindIP, Items: []string{"192.0.2.1", "198.51.100.0/24"}}
			tc.mutate(&l)
			checkFields(t, l.Validate(), tc.want...)
		})
	}
}

func TestListNormalize(t *testing.T) {
	l := List{Name: " ips ", Kind: " ip ", Description: " d ", Items: []string{"192.0.2.9", "192.0.2.1", "192.0.2.9"}}
	l.Normalize()
	if l.Name != "ips" || l.Kind != "ip" || l.Description != "d" || !slices.Equal(l.Items, []string{"192.0.2.1", "192.0.2.9"}) {
		t.Errorf("normalized = %+v", l)
	}
	// Invalid items are kept for Validate to report.
	l = List{Name: "x", Kind: "ip", Items: []string{"nope"}}
	l.Normalize()
	if !slices.Equal(l.Items, []string{"nope"}) {
		t.Errorf("items = %q", l.Items)
	}
	checkFields(t, l.Validate(), "items[0]")
	l = List{Name: "x", Kind: "string"}
	l.Normalize()
	if l.Items == nil {
		t.Error("items must never be null")
	}
	if l.ScopeID() != "" {
		t.Error("lists are global")
	}
}
