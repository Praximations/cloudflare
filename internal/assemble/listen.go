package assemble

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"net"

	"github.com/Praximations/cloudflare/internal/certs"
	"github.com/Praximations/cloudflare/internal/edge"
)

// ListenAddrs are the addresses of an edge's listeners ("host:port"); ""
// disables one. DNS serves UDP and TCP on the same port.
type ListenAddrs struct {
	HTTP, HTTPS, DNS, Tunnel, Admin string
}

// dnsBindAttempts bounds the retries for an ephemeral DNS port that is free
// on UDP but taken on TCP.
const dnsBindAttempts = 16

// Listen opens the listeners of a. With port 0 the system picks a port
// (Addrs tells which); the DNS TCP listener then takes the port its UDP
// socket was given. On error every listener opened so far is closed.
func Listen(a ListenAddrs) (edge.Listeners, error) {
	var l edge.Listeners
	fail := func(what string, err error) (edge.Listeners, error) {
		CloseListeners(l)
		return edge.Listeners{}, fmt.Errorf("assemble: %s listener: %w", what, err)
	}
	for _, x := range []struct {
		dst  *net.Listener
		addr string
		what string
	}{
		{&l.HTTP, a.HTTP, "http"},
		{&l.HTTPS, a.HTTPS, "https"},
		{&l.Tunnel, a.Tunnel, "tunnel"},
		{&l.Admin, a.Admin, "admin"},
	} {
		if x.addr == "" {
			continue
		}
		ln, err := net.Listen("tcp", x.addr)
		if err != nil {
			return fail(x.what, err)
		}
		*x.dst = ln
	}
	if a.DNS != "" {
		udp, tcp, err := listenDNS(a.DNS)
		if err != nil {
			return fail("dns", err)
		}
		l.DNSUDP, l.DNSTCP = udp, tcp
	}
	return l, nil
}

// listenDNS opens UDP and TCP on the same port of addr.
func listenDNS(addr string) (net.PacketConn, net.Listener, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, nil, err
	}
	ephemeral := port == "0" || port == ""
	for attempt := 1; ; attempt++ {
		udp, err := net.ListenPacket("udp", addr)
		if err != nil {
			return nil, nil, err
		}
		tcpAddr := addr
		if ephemeral {
			tcpAddr = net.JoinHostPort(host, fmt.Sprint(udp.LocalAddr().(*net.UDPAddr).Port))
		}
		tcp, err := net.Listen("tcp", tcpAddr)
		if err == nil {
			return udp, tcp, nil
		}
		_ = udp.Close()
		if !ephemeral || attempt == dnsBindAttempts {
			return nil, nil, err
		}
	}
}

// Addrs returns the bound addresses of l ("" for a listener not set); DNS
// is the UDP address (TCP shares its port).
func Addrs(l edge.Listeners) ListenAddrs {
	var a ListenAddrs
	if l.HTTP != nil {
		a.HTTP = l.HTTP.Addr().String()
	}
	if l.HTTPS != nil {
		a.HTTPS = l.HTTPS.Addr().String()
	}
	if l.Tunnel != nil {
		a.Tunnel = l.Tunnel.Addr().String()
	}
	if l.Admin != nil {
		a.Admin = l.Admin.Addr().String()
	}
	switch {
	case l.DNSUDP != nil:
		a.DNS = l.DNSUDP.LocalAddr().String()
	case l.DNSTCP != nil:
		a.DNS = l.DNSTCP.Addr().String()
	}
	return a
}

// CloseListeners closes every listener of l that is set.
func CloseListeners(l edge.Listeners) {
	for _, c := range []interface{ Close() error }{l.HTTP, l.HTTPS, l.Tunnel, l.Admin, l.DNSTCP} {
		if c != nil {
			_ = c.Close()
		}
	}
	if l.DNSUDP != nil {
		_ = l.DNSUDP.Close()
	}
}

// DevTLSConfig returns a server TLS config with a fresh key and a leaf the
// dev CA issued for hostnames (e.g. the tunnel listener's "localhost"), for
// development and tests. Clients verify it with the dev CA's certificate.
func DevTLSConfig(ctx context.Context, ca *certs.DevCA, hostnames ...string) (*tls.Config, error) {
	if ca == nil {
		return nil, errors.New("assemble: no dev CA")
	}
	key, err := certs.GenerateKey()
	if err != nil {
		return nil, err
	}
	iss, err := ca.Issue(ctx, certs.IssueRequest{Hostnames: hostnames, Key: key})
	if err != nil {
		return nil, fmt.Errorf("assemble: dev TLS certificate: %w", err)
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{{Certificate: iss.ChainDER, PrivateKey: key}},
	}, nil
}

// RandomToken returns a fresh random bearer token: 32 bytes from
// crypto/rand, base64url without padding.
func RandomToken() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("assemble: random token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}
