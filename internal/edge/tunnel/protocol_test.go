package tunnel

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

func TestReadLine(t *testing.T) {
	cases := []struct {
		name, in string
		max      int
		want     string
		err      error
	}{
		{"simple", "abc\nrest", 16, "abc", nil},
		{"empty line", "\nrest", 16, "", nil},
		{"exactly max with newline", "abc\n", 4, "abc", nil},
		{"one over max", "abcd\n", 4, "", errLineTooLong},
		{"no newline before EOF", "abc", 16, "", io.ErrUnexpectedEOF},
		{"empty input", "", 16, "", io.ErrUnexpectedEOF},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// OneByteReader also proves partial reads are handled.
			got, err := readLine(iotest.OneByteReader(strings.NewReader(tc.in)), tc.max)
			if !errors.Is(err, tc.err) || string(got) != tc.want {
				t.Fatalf("got %q, %v; want %q, %v", got, err, tc.want, tc.err)
			}
		})
	}
}

// TestReadLineDoesNotOverRead: the bytes after the newline belong to
// HTTP/2 and must stay unread.
func TestReadLineDoesNotOverRead(t *testing.T) {
	r := strings.NewReader("hello\nPRI * HTTP/2.0")
	if _, err := readLine(r, maxHelloSize); err != nil {
		t.Fatal(err)
	}
	rest, _ := io.ReadAll(r)
	if string(rest) != "PRI * HTTP/2.0" {
		t.Fatalf("rest = %q", rest)
	}
}

func TestReadLineReadError(t *testing.T) {
	boom := errors.New("boom")
	if _, err := readLine(iotest.ErrReader(boom), 16); !errors.Is(err, boom) {
		t.Fatalf("err = %v", err)
	}
}

func TestWriteLine(t *testing.T) {
	var b bytes.Buffer
	if err := writeLine(&b, reply{OK: false, Error: rejAuth}); err != nil {
		t.Fatal(err)
	}
	if b.String() != `{"ok":false,"error":"authentication failed"}`+"\n" {
		t.Fatalf("%q", b.String())
	}
	b.Reset()
	_ = writeLine(&b, reply{OK: true})
	if b.String() != `{"ok":true}`+"\n" {
		t.Fatalf("%q", b.String())
	}
}

func TestParseHello(t *testing.T) {
	h, why := parseHello([]byte(`{"v":1,"tunnel_id":"tn_1","secret":"s e c r e t","connector_id":"c-1","version":"1.2.3","extra":true}`))
	if why != "" || h.TunnelID != "tn_1" || h.Secret != "s e c r e t" || h.ConnectorID != "c-1" || h.Version != "1.2.3" {
		t.Fatalf("%+v %q", h, why)
	}
	// Secrets are opaque: any bytes up to the bound.
	if _, why := parseHello([]byte(`{"v":1,"tunnel_id":"t","secret":"` + strings.Repeat("\\u00e9", maxSecretLen/2) + `"}`)); why != "" {
		t.Fatalf("non-ASCII secret: %q", why)
	}
	if _, why := parseHello([]byte(`{"v":1.5,"tunnel_id":"t","secret":"s"}`)); why != rejMalformed {
		t.Fatalf("fractional version: %q", why)
	}
}

func TestPrintable(t *testing.T) {
	cases := []struct {
		s    string
		max  int
		want bool
	}{
		{"", 4, true},
		{"abc~", 4, true},
		{"abcde", 4, false},
		{"a b", 4, false},
		{"a\tb", 4, false},
		{"\x7f", 4, false},
		{"é", 4, false},
	}
	for _, tc := range cases {
		if got := printable(tc.s, tc.max); got != tc.want {
			t.Errorf("printable(%q, %d) = %v", tc.s, tc.max, got)
		}
	}
}
