package main

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"testing"
)

// TestControlTransport checks the transport of -control-ca-file: a clone of
// http.DefaultTransport (proxy from the environment, dial and TLS-handshake
// timeouts, idle-connection bounds, HTTP/2) that verifies the control
// plane with the given CAs only, and shares nothing with the default.
func TestControlTransport(t *testing.T) {
	pool := x509.NewCertPool()
	tr := controlTransport(pool)
	def := http.DefaultTransport.(*http.Transport)
	switch {
	case tr == def:
		t.Fatal("controlTransport returned http.DefaultTransport itself")
	case tr.Proxy == nil:
		t.Error("no proxy from the environment")
	case tr.DialContext == nil:
		t.Error("no dialer: dials are bounded by nothing but the request context")
	case tr.TLSHandshakeTimeout <= 0 || tr.TLSHandshakeTimeout != def.TLSHandshakeTimeout:
		t.Errorf("TLSHandshakeTimeout = %s, want the default %s", tr.TLSHandshakeTimeout, def.TLSHandshakeTimeout)
	case tr.IdleConnTimeout <= 0 || tr.IdleConnTimeout != def.IdleConnTimeout:
		t.Errorf("IdleConnTimeout = %s, want the default %s", tr.IdleConnTimeout, def.IdleConnTimeout)
	case tr.MaxIdleConns != def.MaxIdleConns || tr.ExpectContinueTimeout != def.ExpectContinueTimeout:
		t.Errorf("MaxIdleConns %d, ExpectContinueTimeout %s: want the default's", tr.MaxIdleConns, tr.ExpectContinueTimeout)
	case !tr.ForceAttemptHTTP2:
		t.Error("HTTP/2 is not attempted with the custom TLS config")
	case tr.TLSClientConfig == nil || tr.TLSClientConfig.RootCAs != pool:
		t.Error("the control CAs are not the root CAs")
	case tr.TLSClientConfig.MinVersion != tls.VersionTLS12:
		t.Errorf("MinVersion = %x, want TLS 1.2", tr.TLSClientConfig.MinVersion)
	case tr.TLSClientConfig.InsecureSkipVerify:
		t.Error("verification is off")
	}
	if def.TLSClientConfig != nil && def.TLSClientConfig.RootCAs == pool {
		t.Fatal("controlTransport changed http.DefaultTransport")
	}
}
