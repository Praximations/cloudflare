package connector

import (
	"encoding/json"
	"errors"
	"io"
)

// Tunnel protocol v1 (see internal/edge/tunnel for the edge side). The
// connector ships to customer hosts and imports no platform package, so the
// few wire definitions are repeated here; both sides' tests pin them.

// ALPN is the TLS application protocol of tunnel protocol v1.
const ALPN = "platform-tunnel/1"

const (
	protocolVersion = 1
	maxLineSize     = 4 << 10 // hello and reply lines, newline included
	maxIDLen        = 128
	maxSecretLen    = 1024
	maxVersionLen   = 64
)

type hello struct {
	V           int    `json:"v"`
	TunnelID    string `json:"tunnel_id"`
	Secret      string `json:"secret"`
	ConnectorID string `json:"connector_id"`
	Version     string `json:"version"`
}

type reply struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

var errLineTooLong = errors.New("connector: protocol line too long")

// readLine reads one '\n'-terminated line of at most max bytes (newline
// included) without reading past it: the edge's HTTP/2 preface follows the
// reply immediately.
func readLine(r io.Reader, max int) ([]byte, error) {
	buf := make([]byte, 0, 64)
	var b [1]byte
	for total := 0; ; {
		n, err := r.Read(b[:])
		if n == 1 {
			total++
			if b[0] == '\n' {
				return buf, nil
			}
			if total >= max {
				return nil, errLineTooLong
			}
			buf = append(buf, b[0])
			continue
		}
		if err != nil {
			if err == io.EOF {
				return nil, io.ErrUnexpectedEOF
			}
			return nil, err
		}
	}
}

// encodeHello returns the hello line, newline included.
func encodeHello(h hello) ([]byte, error) {
	b, err := json.Marshal(h)
	if err != nil {
		return nil, err
	}
	b = append(b, '\n')
	if len(b) > maxLineSize {
		return nil, errors.New("connector: hello exceeds 4 KiB")
	}
	return b, nil
}

// printable reports whether s is at most max bytes of printable, non-space
// ASCII (the edge rejects anything else).
func printable(s string, max int) bool {
	if len(s) > max {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= ' ' || s[i] > '~' {
			return false
		}
	}
	return true
}

// helloVersion returns v as edges accept it: at most 64 bytes of printable,
// non-space ASCII, other bytes replaced by '_'. Edges reject a malformed
// hello, so a release stamped with an odd version string must not be locked
// out of every edge.
func helloVersion(v string) string {
	b := make([]byte, 0, min(len(v), maxVersionLen))
	for i := 0; i < len(v) && len(b) < maxVersionLen; i++ {
		c := v[i]
		if c <= ' ' || c > '~' {
			c = '_'
		}
		b = append(b, c)
	}
	return string(b)
}
