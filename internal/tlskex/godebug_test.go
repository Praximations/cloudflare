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

// subprocessEnv marks the re-executed test binary of TestSelfTestGODEBUG.
const subprocessEnv = "TLSKEX_SELFTEST_CHILD"

// TestSelfTestChild runs only in the subprocess: it reports SelfTest's
// verdict and what a default handshake and a Require'd one negotiate under
// the GODEBUG the parent set.
func TestSelfTestChild(t *testing.T) {
	if os.Getenv(subprocessEnv) != "1" {
		t.Skip("subprocess of TestSelfTestGODEBUG")
	}
	verdict := "ok"
	switch err := SelfTest(context.Background()); {
	case errors.Is(err, ErrDefaultClassical):
		verdict = "default_classical"
	case errors.Is(err, ErrPQUnavailable):
		verdict = "unavailable"
	case err != nil:
		verdict = "other:" + err.Error()
	}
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
	fmt.Printf("RESULT selftest=%s default=%s required=%s\n", verdict, label(false), label(true))
}

// TestSelfTestGODEBUG re-executes the test binary under the GODEBUG
// settings that change the key exchange and checks the self-test's verdict
// and what RecordConn records for a default handshake (measured on go1.27.5):
//
//   - tlsmlkem=0 removes the hybrids from the defaults only: the default
//     handshake is classical (P384 first in Go 1.27's classical order), a
//     Require'd one still hybrid; SelfTest reports ErrDefaultClassical;
//   - tlssecpmlkem=0 removes only the SecP*MLKEM groups: X25519MLKEM768
//     stays the default and the self-test passes;
//   - fips140=on keeps the hybrids in Go 1.27 (Go 1.24 removed them);
//   - tlskex=pq allows post-quantum key exchanges only: everything hybrid.
func TestSelfTestGODEBUG(t *testing.T) {
	if os.Getenv(subprocessEnv) == "1" {
		t.Skip("in the subprocess")
	}
	for _, c := range []struct {
		godebug string
		want    string
	}{
		{"", "selftest=ok default=X25519MLKEM768 required=X25519MLKEM768"},
		{"tlsmlkem=0", "selftest=default_classical default=P384 required=X25519MLKEM768"},
		{"tlssecpmlkem=0", "selftest=ok default=X25519MLKEM768 required=X25519MLKEM768"},
		{"fips140=on", "selftest=ok default=X25519MLKEM768 required=X25519MLKEM768"},
		{"tlskex=pq", "selftest=ok default=X25519MLKEM768 required=X25519MLKEM768"},
		{"tlsmlkem=0,tlsdemote256ecc=0", "selftest=default_classical default=X25519 required=X25519MLKEM768"},
	} {
		t.Run("GODEBUG="+c.godebug, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^TestSelfTestChild$", "-test.count=1")
			cmd.Env = append(os.Environ(), subprocessEnv+"=1", "GODEBUG="+c.godebug)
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
