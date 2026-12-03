package policy

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

// Error is a syntax, type or limit error in an expression. Pos is the
// 0-based byte offset in the source the error refers to.
type Error struct {
	Pos int
	Msg string
}

func (e *Error) Error() string { return fmt.Sprintf("policy: %s (at offset %d)", e.Msg, e.Pos) }

func errAt(pos int, format string, args ...any) *Error {
	return &Error{Pos: pos, Msg: fmt.Sprintf(format, args...)}
}

// Evaluation errors.
var (
	// ErrBudget is returned by Eval when the step budget is exhausted.
	ErrBudget = errors.New("policy: evaluation budget exhausted")
	// ErrMissingList is returned (wrapped, naming the list) by Eval when an
	// expression references a $list that is absent from Sets.
	ErrMissingList = errors.New("policy: list not provided")
	// ErrInternal is returned (wrapped) by Eval when evaluation failed
	// unexpectedly, e.g. the Env panicked. The panic is recovered.
	ErrInternal = errors.New("policy: internal evaluation error")
)

// formatWidth is the widest source excerpt FormatError shows.
const formatWidth = 72

// FormatError renders err for an API response. For an *Error it shows the
// offending source line with a caret under the error position:
//
//	unknown field "http.hots" (line 1, column 1)
//	  http.hots == "a"
//	  ^
//
// Other errors are returned as err.Error(); nil gives "".
func FormatError(expr string, err error) string {
	if err == nil {
		return ""
	}
	var pe *Error
	if !errors.As(err, &pe) {
		return err.Error()
	}
	pos := min(max(pe.Pos, 0), len(expr))
	for pos > 0 && pos < len(expr) && !utf8.RuneStart(expr[pos]) {
		pos--
	}
	lineStart := strings.LastIndexByte(expr[:pos], '\n') + 1
	lineEnd := len(expr)
	if i := strings.IndexByte(expr[pos:], '\n'); i >= 0 {
		lineEnd = pos + i
	}
	line := expr[lineStart:lineEnd]
	col := pos - lineStart
	lineNo := strings.Count(expr[:lineStart], "\n") + 1

	// Window long lines around the caret, on rune boundaries.
	from, prefix := 0, ""
	if len(line) > formatWidth && col > formatWidth/2 {
		from, prefix = col-formatWidth/2, "..."
		for from < col && !utf8.RuneStart(line[from]) {
			from++
		}
	}
	to, suffix := len(line), ""
	if to-from > formatWidth {
		to, suffix = from+formatWidth, "..."
		for to > col && to < len(line) && !utf8.RuneStart(line[to]) {
			to--
		}
	}
	shown := sanitize(line[from:to])

	var indent strings.Builder
	indent.WriteString(strings.Repeat(" ", len(prefix)))
	for _, r := range line[from:col] {
		if r == '\t' {
			indent.WriteByte('\t')
		} else {
			indent.WriteByte(' ')
		}
	}
	column := utf8.RuneCountInString(line[:col]) + 1
	return fmt.Sprintf("%s (line %d, column %d)\n  %s%s%s\n  %s^", pe.Msg, lineNo, column, prefix, shown, suffix, indent.String())
}

// sanitize replaces control characters (other than tab) and invalid UTF-8
// with '?' so an excerpt cannot corrupt a terminal or log line. Each rune
// stays one column wide.
func sanitize(s string) string {
	clean := true
	for _, r := range s {
		if (r < 0x20 && r != '\t') || r == 0x7f || r == utf8.RuneError {
			clean = false
			break
		}
	}
	if clean {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		if (r < 0x20 && r != '\t') || r == 0x7f || r == utf8.RuneError {
			b.WriteByte('?')
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}
