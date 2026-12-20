package tlskex

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"testing"
)

// TestSelfTestCertKinds: every kind of self-test certificate completes a
// Require'd hybrid handshake under the default policy (the fallbacks used
// under GODEBUG tlsauth included), and certAllowed accepts it.
func TestSelfTestCertKinds(t *testing.T) {
	for _, k := range []certKind{certP256, certMLDSA65, certP384} {
		t.Run(k.String(), func(t *testing.T) {
			tc, err := pickCert([]certKind{k})
			if err != nil || tc.kind != k {
				t.Fatalf("pickCert(%s): %v %v", k, tc.kind, err)
			}
			if err := certAllowed(&tc.cert, k.scheme()); err != nil {
				t.Errorf("certAllowed: %v", err)
			}
			r, err := selfHandshake(context.Background(), tc.cert, tc.pool, true)
			if err != nil || !r.Hybrid() {
				t.Fatalf("handshake with the %s certificate: %+v %v", k, r, err)
			}
		})
	}
	if k := certKind(9).String(); k != "certKind(9)" {
		t.Errorf("unknown kind %q", k)
	}
	if tc, _ := pickedCert(); tc.kind != certP256 {
		t.Errorf("the default process picked %s, want ECDSA-P256", tc.kind)
	}
}

// TestSelfTestErrors: a certificate failure is not a key-exchange failure;
// the require modes stay closed on it.
func TestSelfTestErrors(t *testing.T) {
	cert := fmt.Errorf("%w: x", ErrSelfTestCertificate)
	for _, c := range []struct {
		err   error
		works bool
	}{
		{nil, true},
		{fmt.Errorf("%w: %w: classical", ErrPQUnavailable, ErrDefaultClassical), true},
		{fmt.Errorf("%w: failed", ErrPQUnavailable), false},
		{cert, false},
	} {
		if got := RequireWorks(c.err); got != c.works {
			t.Errorf("RequireWorks(%v) = %v", c.err, got)
		}
	}
	if errors.Is(cert, ErrPQUnavailable) {
		t.Error("ErrSelfTestCertificate wraps ErrPQUnavailable")
	}
	for _, c := range []struct {
		err    error
		policy bool
	}{
		{nil, false},
		{errors.New("remote error: tls: handshake failure"), false},
		{fmt.Errorf("remote error: tls: handshake failure (server: %w)", errors.New("tls: certificate is not allowed by GODEBUG setting tlsauth=pq")), true},
	} {
		if got := certPolicyError(c.err); got != c.policy {
			t.Errorf("certPolicyError(%v) = %v", c.err, got)
		}
	}
	// No allowed kind: the certificate error, not the key exchange.
	if _, err := pickCert(nil); !errors.Is(err, ErrSelfTestCertificate) || errors.Is(err, ErrPQUnavailable) {
		t.Errorf("pickCert(nil): %v", err)
	}
	if err := certAllowed(&tls.Certificate{}, tls.ECDSAWithP256AndSHA256); err == nil {
		t.Error("an empty certificate is allowed")
	}
}
