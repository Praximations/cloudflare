package connector

import (
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// The tunnel protocol (see internal/edge/tunnel for the edge side). The
// connector ships to customer hosts and imports no platform package, so the
// few wire definitions are repeated here; both sides' tests pin them.

// TLS application protocols: ALPN is tunnel protocol v1 (the hello carries
// the tunnel's secret), ALPN2 is v2 (the hello carries a signature by the
// connector's key).
const (
	ALPN  = "platform-tunnel/1"
	ALPN2 = "platform-tunnel/2"
)

const (
	protocolVersion    = 1
	keyProtocolVersion = 2
	maxLineSize        = 4 << 10 // v1 hello and reply lines, newline included
	maxKeyLineSize     = 8 << 10 // v2 hello line, newline included
	maxIDLen           = 128
	maxSecretLen       = 1024
	maxVersionLen      = 64
	maxAlgLen          = 32
	maxKeyIDLen        = 64
)

type hello struct {
	V           int    `json:"v"`
	TunnelID    string `json:"tunnel_id"`
	Secret      string `json:"secret"`
	ConnectorID string `json:"connector_id"`
	Version     string `json:"version"`
}

// keyHello is the v2 hello.
type keyHello struct {
	V           int    `json:"v"`
	TunnelID    string `json:"tunnel_id"`
	ConnectorID string `json:"connector_id"`
	Version     string `json:"version"`
	Alg         string `json:"alg"`
	KeyID       string `json:"key_id"`
	Sig         []byte `json:"sig"`
}

type reply struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

// rejAuth is an edge's answer to a connector it does not know or whose
// credential it does not accept. (Its other answers are not about those.)
const rejAuth = "authentication failed"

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

// The message a v2 hello signs: authPrefix, then 32 bytes of keying material
// exported from the TLS connection (RFC 5705, RFC 8446 section 7.5) for
// exporterLabel and a context of the hello's other fields. No other
// connection has the same keying material, so the signature is worth
// nothing to whoever sees or relays the hello. Edges compute the same
// bytes: never change them under protocol version 2.
const (
	exporterLabel = "EXPERIMENTAL-platform-tunnel-auth" // RFC 5705 section 4: EXPERIMENTAL is for private use
	authPrefix    = "platform-tunnel-auth-v2\x00"
	ekmLen        = 32
)

// authContext is the exporter context: the protocol version, then each
// field preceded by its length (big-endian, 16 bits).
func authContext(tunnelID, connectorID, alg, keyID string) []byte {
	b := []byte{keyProtocolVersion}
	for _, s := range []string{tunnelID, connectorID, alg, keyID} {
		b = binary.BigEndian.AppendUint16(b, uint16(len(s))) // validate bounds them
		b = append(b, s...)
	}
	return b
}

// encodeKeyHello signs h with k for the connection with state cs and
// returns the hello line, newline included.
func encodeKeyHello(cs *tls.ConnectionState, h keyHello, k KeySigner) ([]byte, error) {
	ekm, err := cs.ExportKeyingMaterial(exporterLabel, authContext(h.TunnelID, h.ConnectorID, h.Alg, h.KeyID), ekmLen)
	if err != nil {
		return nil, fmt.Errorf("the tls connection cannot carry key authentication: %w", err)
	}
	if h.Sig, err = k.SignTunnelAuth(append([]byte(authPrefix), ekm...)); err != nil {
		return nil, fmt.Errorf("sign hello: %w", err)
	}
	b, err := json.Marshal(h)
	if err != nil {
		return nil, err
	}
	if b = append(b, '\n'); len(b) > maxKeyLineSize {
		return nil, errors.New("connector: hello exceeds 8 KiB")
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
