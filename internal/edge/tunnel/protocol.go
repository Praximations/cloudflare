package tunnel

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"time"
)

// TLS application protocols of the tunnel listener, which negotiates
// nothing else.
const (
	// ALPN is tunnel protocol v1: the hello carries the tunnel's secret.
	ALPN = "platform-tunnel/1"
	// ALPN2 is tunnel protocol v2: the hello carries a signature by a key
	// registered on the tunnel, valid for this TLS connection only. The
	// listener prefers it. An edge that predates key authentication
	// negotiates ALPN, so a connector knows which edge it talks to (TLS
	// authenticates the choice) before it sends anything.
	ALPN2 = "platform-tunnel/2"
)

const (
	protocolVersion    = 1
	keyProtocolVersion = 2

	// maxHelloSize bounds the hello line, newline included. The reply obeys
	// the same bound.
	maxHelloSize = 4 << 10
	// maxKeyHelloSize bounds the v2 hello line, newline included: an
	// ML-DSA-65 signature takes 4412 bytes of it.
	maxKeyHelloSize = 8 << 10
	maxIDLen        = 128  // tunnel and connector IDs
	maxSecretLen    = 1024 // bytes
	maxVerLen       = 64   // connector software version
	maxAlgLen       = 32   // signature algorithm name
	maxKeyIDLen     = 64   // key ID
)

// hello is the first message on a tunnel connection, sent by the connector
// as one JSON line.
type hello struct {
	V           int    `json:"v"`
	TunnelID    string `json:"tunnel_id"`
	Secret      string `json:"secret"`
	ConnectorID string `json:"connector_id"`
	Version     string `json:"version"`
}

// keyHello is the first message on a v2 connection, one JSON line. Sig
// signs authMessage (auth.go).
type keyHello struct {
	V           int    `json:"v"`
	TunnelID    string `json:"tunnel_id"`
	ConnectorID string `json:"connector_id"`
	Version     string `json:"version"`
	Alg         string `json:"alg"`
	KeyID       string `json:"key_id"`
	Sig         []byte `json:"sig"` // base64
	// Secret is never sent on v2: a hello that carries one is refused, so
	// that a connector that leaks its secret here is noticed.
	Secret string `json:"secret"`
}

// reply is the edge's answer to a hello, one JSON line. On failure the edge
// closes the connection after writing it.
type reply struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

// Rejection reasons sent to connectors in reply.Error. They are deliberately
// coarse: an unknown tunnel and a wrong secret look the same on the wire.
const (
	rejMalformed    = "malformed hello"
	rejVersion      = "unsupported protocol version"
	rejAuth         = "authentication failed"
	rejTooMany      = "too many connections for this tunnel"
	rejALPN         = "tls alpn " + ALPN + " required"
	rejShuttingDown = "edge shutting down"
)

var errLineTooLong = errors.New("tunnel: protocol line too long")

// readLine reads one '\n'-terminated line of at most max bytes (newline
// included) and returns it without the newline. It reads one byte at a time
// so it never consumes bytes past the newline: what follows belongs to
// HTTP/2. The caller bounds the time with a deadline.
func readLine(r io.Reader, max int) ([]byte, error) {
	buf := make([]byte, 0, 512)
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

// writeLine writes v as one JSON line.
func writeLine(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = w.Write(append(b, '\n'))
	return err
}

// parseHello decodes and validates a hello line. On failure it returns the
// rejection reason to send to the connector.
func parseHello(line []byte) (hello, string) {
	var h hello
	if err := json.Unmarshal(line, &h); err != nil {
		return hello{}, rejMalformed
	}
	if h.V != protocolVersion {
		return hello{}, rejVersion
	}
	switch {
	case !printable(h.TunnelID, maxIDLen) || h.TunnelID == "":
		return hello{}, rejMalformed
	case h.Secret == "" || len(h.Secret) > maxSecretLen:
		return hello{}, rejMalformed
	case !printable(h.ConnectorID, maxIDLen):
		return hello{}, rejMalformed
	case !printable(h.Version, maxVerLen):
		return hello{}, rejMalformed
	}
	return h, ""
}

// parseKeyHello is parseHello for v2.
func parseKeyHello(line []byte) (keyHello, string) {
	var h keyHello
	if err := json.Unmarshal(line, &h); err != nil {
		return keyHello{}, rejMalformed
	}
	if h.V != keyProtocolVersion {
		return keyHello{}, rejVersion
	}
	switch {
	case !printable(h.TunnelID, maxIDLen) || h.TunnelID == "",
		!printable(h.ConnectorID, maxIDLen),
		!printable(h.Version, maxVerLen),
		!printable(h.Alg, maxAlgLen) || h.Alg == "",
		!printable(h.KeyID, maxKeyIDLen) || h.KeyID == "",
		len(h.Sig) == 0,
		h.Secret != "":
		return keyHello{}, rejMalformed
	}
	return h, ""
}

// printable reports whether s is at most max bytes of printable,
// non-space ASCII. Identifiers end up in logs and status reports.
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

// reject sends a failure reply (best effort, bounded by the handshake
// deadline already set on c) and closes c.
func reject(c net.Conn, reason string) {
	_ = c.SetWriteDeadline(time.Now().Add(time.Second))
	_ = writeLine(c, reply{OK: false, Error: reason})
	_ = c.Close()
}
