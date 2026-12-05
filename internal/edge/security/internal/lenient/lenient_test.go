package lenient

import (
	"slices"
	"testing"
)

func TestCookies(t *testing.T) {
	tests := []struct {
		name   string
		values []string
		limit  int
		want   []Pair
	}{
		{"simple", []string{"a=1; b=2"}, 0, []Pair{{"a", "1"}, {"b", "2"}}},
		{"several lines", []string{"a=1", "b=2"}, 0, []Pair{{"a", "1"}, {"b", "2"}}},
		{"quote inside the value is kept", []string{`id=1"union`}, 0, []Pair{{"id", `1"union`}}},
		{"backslash", []string{`id=1\union`}, 0, []Pair{{"id", `1\union`}}},
		{"surrounding quotes stripped", []string{`id="x y"`}, 0, []Pair{{"id", "x y"}}},
		{"non-ASCII", []string{"id=caf\xc3\xa9 union"}, 0, []Pair{{"id", "caf\xc3\xa9 union"}}},
		{"non-token name", []string{"i(d)=x"}, 0, []Pair{{"i(d)", "x"}}},
		{"duplicates kept in order", []string{"id=1; id=1 union"}, 0, []Pair{{"id", "1"}, {"id", "1 union"}}},
		{"no '='", []string{"flag; a=1"}, 0, []Pair{{"flag", ""}, {"a", "1"}}},
		{"value with '='", []string{"t=a=b"}, 0, []Pair{{"t", "a=b"}}},
		{"empty parts and blanks", []string{" ; a = 1 ;;\t", ""}, 0, []Pair{{"a", "1"}}},
		{"limit", []string{"a=1; b=2; c=3"}, 2, []Pair{{"a", "1"}, {"b", "2"}}},
	}
	for _, tc := range tests {
		if got := Cookies(tc.values, tc.limit); !slices.Equal(got, tc.want) {
			t.Errorf("%s: Cookies(%q) = %q, want %q", tc.name, tc.values, got, tc.want)
		}
	}
	if got := CookieValues([]string{"a=1; t=x", "t=y; b=2"}, "t"); !slices.Equal(got, []string{"x", "y"}) {
		t.Errorf("CookieValues = %q", got)
	}
}

func TestStripCookie(t *testing.T) {
	tests := []struct {
		in      []string
		want    []string
		removed bool
	}{
		{[]string{"a=1; b=2"}, []string{"a=1; b=2"}, false},
		{[]string{"a=1; c=x; b=2"}, []string{"a=1; b=2"}, true},
		{[]string{"c=x"}, []string{}, true},
		{[]string{"c=x", "a=1", " c = y ;b=2"}, []string{"a=1", "b=2"}, true},
		{[]string{`a="q; r"; c=x`}, []string{`a="q; r"`}, true},
		{[]string{"cc=1; xc=2"}, []string{"cc=1; xc=2"}, false},
	}
	for _, tc := range tests {
		got, removed := StripCookie(tc.in, "c")
		if !slices.Equal(got, tc.want) || removed != tc.removed {
			t.Errorf("StripCookie(%q) = %q, %v; want %q, %v", tc.in, got, removed, tc.want, tc.removed)
		}
	}
}

func TestQuery(t *testing.T) {
	tests := []struct {
		raw  string
		want []Pair
	}{
		{"", nil},
		{"a=1&b=2", []Pair{{"a", "1"}, {"b", "2"}}},
		{"id=1;union", []Pair{{"id", "1;union"}}},
		{"id=1%zzunion", []Pair{{"id", "1%zzunion"}}},
		{"id=1+union&x=%3Cs%3E", []Pair{{"id", "1 union"}, {"x", "<s>"}}},
		{"a&&b=&=c&a=2", []Pair{{"a", ""}, {"b", ""}, {"", "c"}, {"a", "2"}}},
		{"k%2=v%", []Pair{{"k%2", "v%"}}},
		{"q=a=b", []Pair{{"q", "a=b"}}},
	}
	for _, tc := range tests {
		if got := Query(tc.raw); !slices.Equal(got, tc.want) {
			t.Errorf("Query(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
}

func TestUnescape(t *testing.T) {
	tests := []struct {
		in   string
		plus bool
		want string
	}{
		{"a%20b", false, "a b"},
		{"a+b", false, "a+b"},
		{"a+b", true, "a b"},
		{"%", false, "%"},
		{"%4", false, "%4"},
		{"%41", false, "A"},
		{"%zz%41", false, "%zzA"},
		{"%2f%2F", false, "//"},
	}
	for _, tc := range tests {
		if got := Unescape(tc.in, tc.plus); got != tc.want {
			t.Errorf("Unescape(%q, %v) = %q, want %q", tc.in, tc.plus, got, tc.want)
		}
	}
}
