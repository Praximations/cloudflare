package certs

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/acme"
)

// TestACMEErrorsHideDirectoryCredentials: the directory URL may carry
// credentials (userinfo, query). No error the issuer returns, stores
// (AccountStatus, AccountWarnings) or logs shows them, whether the CA
// cannot be reached or quotes the request it refuses, and the texts callers
// of any role read do not show where the pending key file is. The errors
// stay the same for errors.Is and errors.As.
func TestACMEErrorsHideDirectoryCredentials(t *testing.T) {
	const query = "token=QUERYSECRET&k=a%2Fb"
	refusing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		problem(w, http.StatusForbidden, "unauthorized", "no access to "+r.URL.RequestURI(), "")
	}))
	defer refusing.Close()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := l.Addr().String()
	l.Close()
	for _, c := range []struct {
		name, addr, shows string
		is                func(error) bool
	}{
		{"unreachable", closed, `"http://` + closed + `/dir"`, func(err error) bool {
			ue := (*url.Error)(nil)
			ne := (*net.OpError)(nil)
			return errors.As(err, &ue) && errors.As(err, &ne)
		}},
		{"refusing", refusing.Listener.Addr().String(), "no access to /dir?REDACTED", func(err error) bool {
			ae := (*acme.Error)(nil)
			return errors.As(err, &ae) && ae.StatusCode == http.StatusForbidden
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			keyFile := filepath.Join(dir, "acme.key")
			key := mustECKey(t)
			pemBytes, err := EncodeKeyPEM(key)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(keyFile, pemBytes, 0o600); err != nil {
				t.Fatal(err)
			}
			start := func() (*ACMEIssuer, *lockedBuffer) {
				t.Helper()
				logs := &lockedBuffer{}
				iss, err := NewACMEIssuer(ACMEOptions{
					DirectoryURL: "http://eabuser:eabpass@" + c.addr + "/dir?" + query, AccountKey: key, AccountKeyFile: keyFile,
					Solvers: []Solver{newMemSolver(challengeHTTP01)}, Logger: slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
				})
				if err != nil {
					t.Fatal(err)
				}
				return iss, logs
			}
			check := func(what, text string, secrets ...string) {
				t.Helper()
				for _, s := range append(secrets, "eabuser", "eabpass", "QUERYSECRET", query) {
					if strings.Contains(text, s) {
						t.Errorf("%s shows %q:\n%s", what, s, text)
					}
				}
			}
			issue := func(iss *ACMEIssuer) error {
				t.Helper()
				ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
				defer cancel()
				_, err := iss.Issue(ctx, IssueRequest{Hostnames: []string{"example.com"}, Key: mustECKey(t)})
				return err
			}

			iss, logs := start()
			err = issue(iss)
			if err == nil || !c.is(err) || !strings.Contains(err.Error(), c.shows) {
				t.Fatalf("issue: %v, want %q", err, c.shows)
			}
			check("the issuance's error", err.Error())
			check("the log", logs.String())

			// With a pending key: every reader sees the stored reason.
			if err := writePendingKey(keyFile+pendingSuffix, mustECKey(t)); err != nil {
				t.Fatal(err)
			}
			iss, logs = start()
			pending, err := iss.ResolvePendingAccountKey(t.Context())
			if !pending || err == nil || !c.is(err) {
				t.Fatalf("pending %v, err %v", pending, err)
			}
			check("the check's error", err.Error())
			st, ws := iss.AccountStatus(), iss.AccountWarnings()
			if !strings.Contains(st.Unresolved, c.shows) || len(ws) != 1 || !strings.Contains(ws[0], c.shows) || !strings.Contains(ws[0], "kept in acme.key.pending") {
				t.Fatalf("unresolved %q, warnings %q, want %q", st.Unresolved, ws, c.shows)
			}
			if st.PendingFile != keyFile+pendingSuffix {
				t.Errorf("pending file %q", st.PendingFile)
			}
			check("the unresolved reason", st.Unresolved, dir)
			check("the warning", ws[0], dir)
			err = issue(iss)
			if !errors.Is(err, ErrRolloverUnresolved) {
				t.Fatalf("issue with a pending key: %v", err)
			}
			check("the issuance's error with a pending key", err.Error(), dir)
			if _, err = iss.RolloverAccountKey(t.Context(), ""); !errors.Is(err, ErrRolloverUnresolved) {
				t.Fatalf("rollover: %v", err)
			}
			check("the rollover's error", err.Error())
			check("the log", logs.String())
			if !strings.Contains(logs.String(), dir) {
				t.Error("the log does not say where the pending file is")
			}

			// A pending file that cannot be used: its reason names the file.
			if err := os.Remove(keyFile + pendingSuffix); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(keyFile+pendingSuffix, 0o700); err != nil {
				t.Fatal(err)
			}
			iss, _ = start()
			if u := iss.AccountStatus().Unresolved; !strings.Contains(u, "acme.key.pending is not a regular file") {
				t.Errorf("unresolved %q", u)
			}
			check("the reason of an unusable file", iss.AccountStatus().Unresolved, dir)
		})
	}

	_, err = NewACMEIssuer(ACMEOptions{DirectoryURL: "ftp://eabuser:eabpass@acme.invalid/dir?" + query, AccountKey: mustECKey(t)})
	if err == nil || strings.Contains(err.Error(), "QUERYSECRET") || strings.Contains(err.Error(), "eab") {
		t.Errorf("a bad directory URL: %v", err)
	}
}

// TestACMEAccountPublicKey: the issuer shows the public half of the account
// key in use, the new one after a rollover.
func TestACMEAccountPublicKey(t *testing.T) {
	key := mustECKey(t)
	e := newRolloverEnv(t, key)
	if err := e.issue(t); err != nil {
		t.Fatal(err)
	}
	if pub := e.issuer().AccountPublicKey(); !key.PublicKey.Equal(pub) {
		t.Fatalf("before the rollover: %v", pub)
	}
	if _, err := e.issuer().RolloverAccountKey(t.Context(), ""); err != nil {
		t.Fatal(err)
	}
	want := e.fileKey(t).Public().(*ecdsa.PublicKey)
	if pub := e.issuer().AccountPublicKey(); !want.Equal(pub) || key.PublicKey.Equal(pub) {
		t.Fatalf("after the rollover: %v, want the key file's %v", pub, want)
	}
}
