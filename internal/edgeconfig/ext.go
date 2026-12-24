package edgeconfig

import (
	"strconv"
	"strings"
)

// Extension lines.
//
// Edges of builds without kept.go refuse a whole config that holds a field
// they do not know. A string field that they already decode can carry a
// feature's data past them. A feature that need not run beside such edges
// gets a field of its own: an edge reports a field that it ignores, but not
// an extension line or a member of its body. The carrier's value is a name
// followed by extension lines:
//
//	<name>
//	<name> "\n" <ext-name> "/" <major> " " <body> ["\n" ...]
//
// The name is the field's meaning for every reader (BotConfig.VersionName).
// Each extension line names its extension and the extension's major
// version; the body is the extension's own syntax (JSON so far). Readers
// ignore lines whose ext-name they do not know, so a later extension never
// disturbs an earlier one. A reader that knows an ext-name but not its
// major refuses that extension only (a restricting change bumps the major;
// an addition that is safe to ignore keeps it).

// Ext is one extension line.
type Ext struct {
	Name string // before the '/'
	// Major is the extension's major version, or -1 when the line has no
	// "/<digits>" after its name.
	Major int
	Body  string // after the first ' '; "" when the line has none

	raw string // the line as parsed, kept by formatExtLines
}

// maxExtMajor bounds the digits of a major version.
const maxExtMajor = 9999

// ParseExtLines splits a carrier value into its name (up to the first
// '\n') and its extension lines, in order. Empty lines are skipped. It
// never fails: lines that do not follow the grammar come back with Major
// -1, and readers that do not know them ignore them.
func ParseExtLines(s string) (name string, exts []Ext) {
	name, rest, found := strings.Cut(s, "\n")
	if !found {
		return name, nil
	}
	for line := range strings.SplitSeq(rest, "\n") {
		if line == "" {
			continue
		}
		head, body, _ := strings.Cut(line, " ")
		n, ver, ok := strings.Cut(head, "/")
		e := Ext{Name: n, Major: -1, Body: body, raw: line}
		if ok {
			e.Major = parseMajor(ver)
		}
		exts = append(exts, e)
	}
	return name, exts
}

// parseMajor returns the decimal value of s, or -1 if s is not 1 to 4
// ASCII digits.
func parseMajor(s string) int {
	if s == "" || len(s) > 4 {
		return -1
	}
	n := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < '0' || c > '9' {
			return -1
		}
		n = n*10 + int(c-'0')
	}
	if n > maxExtMajor {
		return -1
	}
	return n
}

// formatExtLines is the inverse of ParseExtLines: parsed lines are written
// back as they were.
func formatExtLines(name string, exts []Ext) string {
	var b strings.Builder
	b.WriteString(name)
	for _, e := range exts {
		b.WriteByte('\n')
		if e.raw != "" {
			b.WriteString(e.raw)
			continue
		}
		b.WriteString(e.Name)
		if e.Major >= 0 {
			b.WriteByte('/')
			b.WriteString(strconv.Itoa(e.Major))
		}
		if e.Body != "" {
			b.WriteByte(' ')
			b.WriteString(e.Body)
		}
	}
	return b.String()
}
