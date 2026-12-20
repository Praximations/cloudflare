package tlskex

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func discardLog() *log.Logger { return log.New(io.Discard, "", 0) }

// subprocessEnv marks the re-executed test binary of TestSelfTestGODEBUG;
// subprocessKindsEnv, if set, restricts the self-test's certificate kinds
// there (a comma-separated list of p256, mldsa65, p384).
const (
	subprocessEnv      = "TLSKEX_SELFTEST_CHILD"
	subprocessKindsEnv = "TLSKEX_SELFTEST_KINDS"
)

// TestSelfTestChild runs only in the subprocess: it reports SelfTest's
// verdict, the certificate it used, what a default handshake and a
// Require'd one negotiate with that certificate, and how a Require'd
// handshake with an ECDSA P-256 certificate ends (ok, policy: refused by
// the certificate policy, kex: another failure) under the GODEBUG the
// parent set.
func TestSelfTestChild(t *testing.T) {
	if os.Getenv(subprocessEnv) != "1" {
		t.Skip("subprocess of TestSelfTestGODEBUG")
	}
	if v := os.Getenv(subprocessKindsEnv); v != "" {
		names := map[string]certKind{"p256": certP256, "mldsa65": certMLDSA65, "p384": certP384}
		selfTestKinds = nil
		for _, n := range strings.Split(v, ",") {
			k, ok := names[n]
			if !ok {
				t.Fatalf("unknown kind %q", n)
			}
			selfTestKinds = append(selfTestKinds, k)
		}
	}
	verdict := "ok"
	switch err := SelfTest(context.Background()); {
	case errors.Is(err, ErrSelfTestCertificate) && errors.Is(err, ErrPQUnavailable):
		verdict = "certificate_and_unavailable:" + err.Error()
	case errors.Is(err, ErrSelfTestCertificate):
		verdict = "certificate"
	case errors.Is(err, ErrDefaultClassical):
		verdict = "default_classical"
	case errors.Is(err, ErrPQUnavailable):
		verdict = "unavailable:" + err.Error()
	case err != nil:
		verdict = "other:" + err.Error()
	}
	cert, defaultLabel, requiredLabel := "none", "none", "none"
	if tc, err := pickedCert(); err == nil {
		label := func(require bool) string {
			cli, srv := testConfigs(t)
			if require {
				Require(cli)
				Require(srv)
			}
			m := NewMonitor(nil)
			_, s, err := handshakeConns(t, pairs[1], cli, srv)
			if err != nil {
				return "error"
			}
			RecordConn(s, PathVisitor, m)
			r, _ := m.Last(PathVisitor)
			return r.Label
		}
		cert, defaultLabel, requiredLabel = tc.kind.String(), label(false), label(true)
	}
	p256 := "ok"
	if tc, err := newTestCert(certP256); err != nil {
		p256 = "generate:" + err.Error()
	} else if _, err := selfHandshake(context.Background(), tc.cert, tc.pool, true); certPolicyError(err) {
		p256 = "policy"
	} else if err != nil {
		p256 = "kex:" + err.Error()
	}
	fmt.Printf("RESULT selftest=%s cert=%s default=%s required=%s p256=%s\n", verdict, cert, defaultLabel, requiredLabel, p256)
}

// TestSelfTestGODEBUG re-executes the test binary under the GODEBUG
// settings that change the key exchange or the certificates and checks
// the self-test's verdict, its certificate and what RecordConn records for
// a default handshake (measured on go1.27.5):
//
//   - tlsmlkem=0 removes the hybrids from the defaults only: the default
//     handshake is classical (P384 first in Go 1.27's classical order), a
//     Require'd one still hybrid; SelfTest reports ErrDefaultClassical;
//   - tlssecpmlkem=0 removes only the SecP*MLKEM groups: X25519MLKEM768
//     stays the default and the self-test passes;
//   - fips140=on keeps the hybrids in Go 1.27 (Go 1.24 removed them);
//   - tlskex=pq allows post-quantum key exchanges only: everything hybrid;
//   - tlsauth=no256ecc and tlsauth=pq refuse ECDSA P-256 certificates
//     (a handshake with one fails on the certificate policy): the
//     self-test uses ML-DSA-65 and passes, as the key exchange is hybrid;
//     tlsauth=no256ecc without ML-DSA falls back to ECDSA P-384; with no
//     allowed kind the self-test reports ErrSelfTestCertificate, not
//     ErrPQUnavailable.
func TestSelfTestGODEBUG(t *testing.T) {
	if os.Getenv(subprocessEnv) == "1" {
		t.Skip("in the subprocess")
	}
	const (
		hybrid    = "default=X25519MLKEM768 required=X25519MLKEM768"
		classical = "default=P384 required=X25519MLKEM768"
	)
	for _, c := range []struct {
		godebug, kinds string
		want           string
	}{
		{"", "", "selftest=ok cert=ECDSA-P256 " + hybrid + " p256=ok"},
		{"tlsmlkem=0", "", "selftest=default_classical cert=ECDSA-P256 " + classical + " p256=ok"},
		{"tlssecpmlkem=0", "", "selftest=ok cert=ECDSA-P256 " + hybrid + " p256=ok"},
		{"fips140=on", "", "selftest=ok cert=ECDSA-P256 " + hybrid + " p256=ok"},
		{"tlskex=pq", "", "selftest=ok cert=ECDSA-P256 " + hybrid + " p256=ok"},
		{"tlsmlkem=0,tlsdemote256ecc=0", "", "selftest=default_classical cert=ECDSA-P256 default=X25519 required=X25519MLKEM768 p256=ok"},
		{"tlsauth=all", "", "selftest=ok cert=ECDSA-P256 " + hybrid + " p256=ok"},
		{"tlsauth=no256ecc", "", "selftest=ok cert=ML-DSA-65 " + hybrid + " p256=policy"},
		{"tlsauth=pq", "", "selftest=ok cert=ML-DSA-65 " + hybrid + " p256=policy"},
		{"tlsauth=pq,tlsmlkem=0", "", "selftest=default_classical cert=ML-DSA-65 " + classical + " p256=policy"},
		{"tlsauth=pq,tlskex=pq", "", "selftest=ok cert=ML-DSA-65 " + hybrid + " p256=policy"},
		{"tlsauth=pq,fips140=on", "", "selftest=ok cert=ML-DSA-65 " + hybrid + " p256=policy"},
		// The fallbacks, with the kinds restricted.
		{"tlsauth=no256ecc", "p256,p384", "selftest=ok cert=ECDSA-P384 " + hybrid + " p256=policy"},
		{"tlsauth=pq", "p256,p384", "selftest=certificate cert=none default=none required=none p256=policy"},
	} {
		name := "GODEBUG=" + c.godebug
		if c.kinds != "" {
			name += "/kinds=" + c.kinds
		}
		t.Run(name, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^TestSelfTestChild$", "-test.count=1")
			cmd.Env = append(os.Environ(), subprocessEnv+"=1", "GODEBUG="+c.godebug, subprocessKindsEnv+"="+c.kinds)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("subprocess: %v\n%s", err, out)
			}
			_, res, ok := strings.Cut(string(out), "RESULT ")
			res, _, _ = strings.Cut(res, "\n")
			if !ok || res != c.want {
				t.Errorf("got %q, want %q\n%s", res, c.want, out)
			}
		})
	}
	_ = tls.VersionTLS13
}
