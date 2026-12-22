package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"maps"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/api"
	"github.com/Praximations/cloudflare/internal/certs"
	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/store"
)

// dirState lists every file under dir with its size, mode, mtime and
// SHA-256, to prove a command changed nothing.
func dirState(t *testing.T, dir string) string {
	t.Helper()
	var b strings.Builder
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		sum := ""
		if fi.Mode().IsRegular() {
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			s := sha256.Sum256(data)
			sum = hex.EncodeToString(s[:])
		}
		rel, _ := filepath.Rel(dir, path)
		b.WriteString(rel + " " + fi.Mode().String() + " " + fi.ModTime().UTC().Format(time.RFC3339Nano) + " " + sum + "\n")
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// secretForms are the forms a secret could leak in (raw, hex, base64,
// and for PEM text its body lines and DER).
func secretForms(s []byte) [][]byte {
	if len(s) < 8 {
		return nil
	}
	out := [][]byte{s, []byte(hex.EncodeToString(s)), []byte(strings.ToUpper(hex.EncodeToString(s)))}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		out = append(out, []byte(enc.EncodeToString(s)))
	}
	if bytes.Contains(s, []byte("-----BEGIN")) {
		rest := s
		for {
			var b *pem.Block
			if b, rest = pem.Decode(rest); b == nil {
				break
			}
			out = append(out, secretForms(b.Bytes)...)
		}
		for _, l := range bytes.Split(s, []byte("\n")) {
			if l = bytes.TrimSpace(l); len(l) >= 16 && !bytes.HasPrefix(l, []byte("-----")) {
				out = append(out, l)
			}
		}
	}
	return out
}

// scanForSecrets fails if an output holds a form of a secret.
func scanForSecrets(t *testing.T, outputs map[string][]byte, secrets map[string][]byte) {
	t.Helper()
	if len(secrets) == 0 {
		t.Fatal("no secrets to scan for")
	}
	for oname, out := range outputs {
		for sname, s := range secrets {
			for _, f := range secretForms(s) {
				if bytes.Contains(out, f) {
					t.Errorf("%s holds the secret %s (as %.40q)", oname, sname, f)
					break
				}
			}
		}
	}
}

// fileSecrets reads every file a test wrote that holds a secret.
func fileSecrets(t *testing.T, paths ...string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	for _, p := range paths {
		out[p] = bytes.TrimSpace(readFileT(t, p))
	}
	return out
}

// storeSecrets reads the private material of a store file: the dev CA key,
// the platform secret, the certificates' keys and every credential digest.
func storeSecrets(t *testing.T, path string) map[string][]byte {
	t.Helper()
	st, err := store.OpenFile(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	out := map[string][]byte{}
	keys := regexp.MustCompile(`^(key_pem|secret|secret_sha256|token_sha256)$`)
	var walk func(prefix string, v any)
	walk = func(prefix string, v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, fv := range x {
				if s, ok := fv.(string); ok && keys.MatchString(k) && s != "" {
					out[prefix+"."+k] = []byte(s)
					if raw, err := hex.DecodeString(s); err == nil {
						out[prefix+"."+k+"(raw)"] = raw
					} else if raw, err := base64.StdEncoding.DecodeString(s); err == nil {
						out[prefix+"."+k+"(raw)"] = raw
					}
				}
				walk(prefix+"."+k, fv)
			}
		case []any:
			for _, el := range x {
				walk(prefix, el)
			}
		}
	}
	err = st.View(context.Background(), func(tx store.Tx) error {
		for _, kind := range []string{model.KindSystem, model.KindCertificate, model.KindTunnel, model.KindNode, model.KindJoinToken, model.KindServiceToken} {
			docs, err := tx.List(kind, "")
			if err != nil {
				return err
			}
			for _, d := range docs {
				var m any
				if err := json.Unmarshal(d.Data, &m); err != nil {
					return err
				}
				walk(kind+"/"+d.ID, m)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func reportItem(t *testing.T, rep *control.CryptoReport, name string) control.CryptoItem {
	t.Helper()
	for _, it := range rep.Items {
		if it.Name == name {
			return it
		}
	}
	t.Fatalf("no item %q", name)
	return control.CryptoItem{}
}

func decodeReport(t *testing.T, out string) *control.CryptoReport {
	t.Helper()
	var rep control.CryptoReport
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("decode the report: %v\n%s", err, out)
	}
	return &rep
}

// TestControlCryptoReport is the acceptance test: a control plane started
// with an ed25519 and an ML-DSA-65 signing key and -dev-ca serves
// GET /api/v1/crypto; after it stopped, `platform control -crypto-report`
// with the same flags prints the same inventory from its files and
// store, exits 0 and changes nothing; neither output holds a secret.
func TestControlCryptoReport(t *testing.T) {
	dir := t.TempDir()
	adminSecret := "admin-secret-token-crypto-0123456789"
	tokFile := writeFile(t, filepath.Join(dir, "admin-token"), adminSecret+"\n", 0o600)
	edKey := filepath.Join(dir, "ed.key")
	if code, _, stderr := runCmd("keygen", "-out", edKey); code != exitOK {
		t.Fatalf("keygen: %s", stderr)
	}
	mlKey := filepath.Join(dir, "ml.key")
	keygenMLDSA(t, mlKey)
	storeDir := filepath.Join(dir, "state")
	if err := os.Mkdir(storeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	storeFile := filepath.Join(storeDir, "store.json")
	flags := []string{"control", "-listen", "127.0.0.1:0", "-store-file", storeFile, "-admin-token-file", tokFile,
		"-dev-ca", "-signing-key-file", edKey, "-signing-key-file", mlKey}

	cp := start(t, flags...)
	url := cp.waitFor(cp.err, regexp.MustCompile(`msg="control plane serving" url=(\S+)`))[1]
	cl := apiClient{t: t, base: url, token: adminSecret}
	var tun struct {
		TunnelSecret string `json:"tunnel_secret"`
	}
	cl.do("POST", "/api/v1/tunnels", map[string]any{"name": "t1"}, &tun)
	req, _ := http.NewRequest("GET", url+"/api/v1/crypto", nil)
	req.Header.Set("Authorization", "Bearer "+adminSecret)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	liveBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("GET /api/v1/crypto: %d %s", resp.StatusCode, liveBody)
	}
	live := decodeReport(t, string(liveBody))
	if live.Source != control.CryptoSourceLive {
		t.Errorf("live source %q", live.Source)
	}
	if it := reportItem(t, live, "api_listener"); it.Status != control.CryptoOK || it.Params != "plain HTTP" {
		t.Errorf("api_listener = %+v", it)
	}
	if it := reportItem(t, live, "kex_self_test"); it.Section != "key_exchange" || it.Status != control.CryptoOK {
		t.Errorf("live kex_self_test = %+v", it)
	}
	if code := cp.stop(); code != exitOK {
		t.Fatalf("control exited %d", code)
	}

	before := dirState(t, dir)
	code, stdout, stderr := runCmd(append(flags, "-crypto-report")...)
	if code != exitOK {
		t.Fatalf("-crypto-report: exit %d\n%s\n%s", code, stdout, stderr)
	}
	if strings.Contains(stderr, "control plane serving") {
		t.Fatal("the report served")
	}
	rep := decodeReport(t, stdout)
	if rep.Source != control.CryptoSourceOffline || rep.Format != control.CryptoReportFormat {
		t.Errorf("source %q format %d", rep.Source, rep.Format)
	}
	var keyRows []control.CryptoItem
	for _, it := range rep.Items {
		if strings.HasPrefix(it.Name, "signing_key:") {
			keyRows = append(keyRows, it)
		}
	}
	if len(keyRows) != 2 || keyRows[0].Algorithm != "Ed25519" || keyRows[0].Quantum != control.QuantumClassical ||
		keyRows[1].Algorithm != "ML-DSA-65" || keyRows[1].Quantum != control.QuantumPost {
		t.Fatalf("signing keys = %+v", keyRows)
	}
	for _, k := range keyRows {
		if lk := reportItem(t, live, k.Name); lk.KeyID != k.KeyID || lk.Fingerprint != k.Fingerprint {
			t.Errorf("%s: live %s/%s, offline %s/%s", k.Name, lk.KeyID, lk.Fingerprint, k.KeyID, k.Fingerprint)
		}
	}
	if it := reportItem(t, rep, "config_signing"); it.Quantum != control.QuantumHybrid || it.Status != control.CryptoOK {
		t.Errorf("config_signing = %+v", it)
	}
	caPEM := readFileT(t, filepath.Join(storeDir, devCAFile))
	caCert, err := certs.ParseChainPEM(caPEM)
	if err != nil {
		t.Fatal(err)
	}
	dc := reportItem(t, rep, "dev_ca")
	if dc.Status != control.CryptoOK || !dc.NotAfter.Equal(caCert[0].NotAfter.UTC()) || dc.DaysLeft == nil || *dc.DaysLeft < 3640 || *dc.DaysLeft > 3650 {
		t.Errorf("dev_ca = %+v", dc)
	}
	if ld := reportItem(t, live, "dev_ca"); ld.Fingerprint != dc.Fingerprint {
		t.Errorf("dev CA fingerprints: live %s, offline %s", ld.Fingerprint, dc.Fingerprint)
	}
	if it := reportItem(t, rep, "platform_secret"); it.CreatedAt.IsZero() {
		t.Errorf("platform_secret = %+v", it)
	}
	if it := reportItem(t, rep, "kex_self_test"); it.Status != control.CryptoOK || it.Section != "report_process" {
		t.Errorf("kex_self_test = %+v", it)
	}
	if it := reportItem(t, rep, "go_toolchain"); !strings.HasPrefix(it.Params, runtime.Version()+" ") {
		t.Errorf("go_toolchain = %+v", it)
	}
	if it := reportItem(t, rep, "tunnel_auth"); it.Count != 1 {
		t.Errorf("tunnel_auth = %+v", it)
	}
	if it := reportItem(t, rep, "audit_log"); !strings.Contains(it.UsedFor, filepath.Join(storeDir, api.AuditFileName)) {
		t.Errorf("audit_log = %+v", it)
	}
	if after := dirState(t, dir); after != before {
		t.Fatalf("-crypto-report changed files:\n%s\nwas\n%s", after, before)
	}

	code, text, stderr := runCmd(append(flags, "-crypto-report", "-crypto-report-format", "text")...)
	if code != exitOK {
		t.Fatalf("text: exit %d: %s", code, stderr)
	}
	if !regexp.MustCompile(`^crypto report \(offline\) \S+: \d+ ok, \d+ warn, 0 bad; 1 post-quantum, 0 hybrid, \d+ not post-quantum\n`).MatchString(text) ||
		!strings.Contains(text, "STATUS") || !strings.Contains(text, "dev_ca") || !strings.Contains(text, "\nnote: ") {
		t.Errorf("text report:\n%s", text)
	}
	if after := dirState(t, dir); after != before {
		t.Fatal("the text report changed files")
	}

	secrets := fileSecrets(t, tokFile, edKey, mlKey)
	secrets["tunnel secret"] = []byte(tun.TunnelSecret)
	for k, v := range storeSecrets(t, storeFile) {
		secrets[k] = v
	}
	if len(secrets) < 8 {
		t.Fatalf("too few secrets found: %v", slices.Sorted(maps.Keys(secrets)))
	}
	scanForSecrets(t, map[string][]byte{"live": liveBody, "json": []byte(stdout), "text": []byte(text), "stderr": []byte(stderr)}, secrets)
}

// A store file that does not exist yet: the report is of an empty store,
// says so, exits 0 and creates nothing (no store, devca.pem or audit log).
func TestControlCryptoReportMissingStore(t *testing.T) {
	dir := t.TempDir()
	tok := writeFile(t, filepath.Join(dir, "admin-token"), "admin-secret-token-0123456789abcdef\n", 0o600)
	before := dirState(t, dir)
	code, stdout, stderr := runCmd("control", "-store-file", filepath.Join(dir, "store.json"), "-admin-token-file", tok, "-dev-ca", "-crypto-report")
	if code != exitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	rep := decodeReport(t, stdout)
	if !slices.ContainsFunc(rep.Notes, func(n string) bool { return strings.Contains(n, "does not exist yet") }) {
		t.Errorf("notes = %q", rep.Notes)
	}
	if it := reportItem(t, rep, "dev_ca"); !strings.Contains(it.Reason, "not created yet") {
		t.Errorf("dev_ca = %+v", it)
	}
	// An empty inventory still lists its sections, with zero counts.
	if it := reportItem(t, rep, "join_tokens"); it.Count != 0 || it.Status != control.CryptoOK {
		t.Errorf("join_tokens = %+v", it)
	}
	if it := reportItem(t, rep, "tunnel_auth"); it.Count != 0 || it.Reason != "no tunnels" {
		t.Errorf("tunnel_auth = %+v", it)
	}
	if after := dirState(t, dir); after != before {
		t.Fatalf("files created:\n%s", after)
	}
	// A missing store directory fails as a start does (exit 1, nothing printed).
	code, stdout, stderr = runCmd("control", "-store-file", filepath.Join(dir, "nope", "store.json"), "-admin-token-file", tok, "-crypto-report")
	if code != exitFail || stdout != "" || !strings.Contains(stderr, "does not exist") {
		t.Errorf("missing directory: exit %d, stdout %q, stderr %s", code, stdout, stderr)
	}
	// So does a value control.New refuses.
	code, stdout, stderr = runCmd("control", "-store-file", filepath.Join(dir, "store.json"), "-admin-token-file", tok,
		"-nameserver", "bad host!", "-crypto-report")
	if code != exitFail || stdout != "" || !strings.Contains(stderr, "bad host!") {
		t.Errorf("bad nameserver: exit %d, stdout %q, stderr %s", code, stdout, stderr)
	}
	if after := dirState(t, dir); after != before {
		t.Fatalf("files created:\n%s", after)
	}
}

// writeCertPair writes a certificate (for 127.0.0.1, valid from nb to na)
// and its key, and returns the files.
func writeCertPair(t *testing.T, dir string, nb, na time.Time) (certFile, keyFile string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"},
		NotBefore: nb, NotAfter: na, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, k.Public(), k)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := certs.EncodeKeyPEM(crypto.Signer(k))
	if err != nil {
		t.Fatal(err)
	}
	certFile = writeFile(t, filepath.Join(dir, "tls.crt"), string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), 0o644)
	keyFile = writeFile(t, filepath.Join(dir, "tls.key"), string(keyPEM), 0o600)
	return certFile, keyFile
}

// A bad item exits 1 with the full report printed and the count logged.
func TestControlCryptoReportBadExit(t *testing.T) {
	dir := t.TempDir()
	tok := writeFile(t, filepath.Join(dir, "admin-token"), "admin-secret-token-0123456789abcdef\n", 0o600)
	certFile, keyFile := writeCertPair(t, dir, time.Now().Add(-90*24*time.Hour), time.Now().Add(-24*time.Hour))
	code, stdout, stderr := runCmd("control", "-store-file", filepath.Join(dir, "store.json"), "-admin-token-file", tok,
		"-tls-cert-file", certFile, "-tls-key-file", keyFile, "-crypto-report")
	if code != exitFail {
		t.Fatalf("exit %d, want %d: %s", code, exitFail, stderr)
	}
	rep := decodeReport(t, stdout)
	if it := reportItem(t, rep, "api_listener_cert"); it.Status != control.CryptoBad || it.FingerprintOf != control.FingerprintOfCertificate {
		t.Errorf("api_listener_cert = %+v", it)
	}
	if rep.Summary.Bad != 1 || !strings.Contains(stderr, "crypto report: 1 items are bad") {
		t.Errorf("summary %+v, stderr %s", rep.Summary, stderr)
	}
	scanForSecrets(t, map[string][]byte{"json": []byte(stdout), "stderr": []byte(stderr)}, fileSecrets(t, tok, keyFile))
}

// Every secret input of a start exists: the report reads them all and
// prints none, in JSON or text.
func TestControlCryptoReportEverySecretInput(t *testing.T) {
	dir := t.TempDir()
	line, err := api.TokenLine("viewer", "viewer-v2-secret-0123456789abcdef", api.RoleViewer, nil, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	v2 := writeFile(t, filepath.Join(dir, "tokens-v2"), string(line)+"\n", 0o600)
	legacy := writeFile(t, filepath.Join(dir, "admin-legacy"), "legacy-admin-secret-0123456789abcdef\n", 0o600)
	edgeTok := writeFile(t, filepath.Join(dir, "edge-token"), "shared-edge-token-secret-0123456789\n", 0o600)
	edKey := filepath.Join(dir, "ed.key")
	if code, _, stderr := runCmd("keygen", "-out", edKey); code != exitOK {
		t.Fatalf("keygen: %s", stderr)
	}
	mlKey := filepath.Join(dir, "ml.key")
	keygenMLDSA(t, mlKey)
	certFile, keyFile := writeCertPair(t, dir, time.Now().Add(-time.Hour), time.Now().Add(300*24*time.Hour))
	acmeK, err := certs.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	acmePEM, _ := certs.EncodeKeyPEM(acmeK)
	acmeKey := writeFile(t, filepath.Join(dir, "acme.key"), string(acmePEM), 0o600)
	fleet := writeFile(t, filepath.Join(dir, "fleet.json"), `{"providers":[{"name":"p","exec":{"command":["/bin/true"],"env":["API_TOKEN=fleet-provider-secret-0123456789"]}}],"targets":[],"guards":{}}`, 0o600)
	storeFile := filepath.Join(dir, "store.json")
	flags := []string{"control", "-listen", "127.0.0.1:0", "-store-file", storeFile, "-admin-token-file", legacy, "-admin-token-file", v2,
		"-edge-token-file", edgeTok, "-signing-key-file", edKey, "-signing-key-file", mlKey, "-dev-ca",
		"-tls-cert-file", certFile, "-tls-key-file", keyFile,
		"-acme-directory", "https://acme.invalid/directory", "-acme-account-key-file", acmeKey,
		"-fleet-config-file", fleet}
	// A start creates the store, the dev CA and the platform secret.
	cp := start(t, flags...)
	cp.waitFor(cp.err, regexp.MustCompile(`msg="control plane serving"`))
	cp.stop()
	before := dirState(t, dir)
	code, js, stderr := runCmd(append(flags, "-crypto-report")...)
	if code != exitOK && code != exitFail {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	rep := decodeReport(t, js)
	if it := reportItem(t, rep, "acme_account_key"); it.FingerprintOf != control.FingerprintOfSPKI || it.Algorithm != "ECDSA" {
		t.Errorf("acme_account_key = %+v", it)
	}
	if it := reportItem(t, rep, "shared_edge_token"); it.Status != control.CryptoWarn {
		t.Errorf("shared_edge_token = %+v", it)
	}
	if it := reportItem(t, rep, "admin_tokens"); it.Status != control.CryptoWarn || it.Count != 2 || it.Counts["viewer"] != 1 {
		t.Errorf("admin_tokens = %+v", it)
	}
	if it := reportItem(t, rep, "api_listener_cert"); it.Status != control.CryptoOK {
		t.Errorf("api_listener_cert = %+v", it)
	}
	_, text, _ := runCmd(append(flags, "-crypto-report", "-crypto-report-format", "text")...)
	if after := dirState(t, dir); after != before {
		t.Fatalf("-crypto-report changed files:\n%s\nwas\n%s", after, before)
	}
	secrets := fileSecrets(t, legacy, edgeTok, edKey, mlKey, keyFile, acmeKey)
	secrets["v2 viewer token"] = []byte("viewer-v2-secret-0123456789abcdef")
	secrets["fleet provider secret"] = []byte("fleet-provider-secret-0123456789")
	for k, v := range storeSecrets(t, storeFile) {
		secrets[k] = v
	}
	scanForSecrets(t, map[string][]byte{"json": []byte(js), "text": []byte(text), "stderr": []byte(stderr)}, secrets)
}

// Usage errors exit 2 before anything is read or created.
func TestControlCryptoReportUsage(t *testing.T) {
	dir := t.TempDir()
	tok := writeFile(t, filepath.Join(dir, "admin-token"), "admin-secret-token-0123456789abcdef\n", 0o600)
	before := dirState(t, dir)
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"-admin-token-file", tok, "-crypto-report", "-crypto-report-format", "xml"}, `-crypto-report-format "xml": want json or text`},
		{[]string{"-admin-token-file", tok, "-crypto-report-format", "text"}, "-crypto-report-format needs -crypto-report"},
		{[]string{"-crypto-report"}, "-admin-token-file is required"},
	} {
		args := append([]string{"control", "-store-file", filepath.Join(dir, "store.json")}, c.args...)
		code, stdout, stderr := runCmd(args...)
		if code != exitUsage || stdout != "" || !strings.Contains(stderr, c.want) {
			t.Errorf("%v: exit %d, stdout %q, stderr %s", c.args, code, stdout, stderr)
		}
	}
	if after := dirState(t, dir); after != before {
		t.Fatalf("files created:\n%s", after)
	}
}

// A missing ACME account key: the item says a start creates it, and the
// report does not.
func TestControlCryptoReportMissingACMEKey(t *testing.T) {
	dir := t.TempDir()
	tok := writeFile(t, filepath.Join(dir, "admin-token"), "admin-secret-token-0123456789abcdef\n", 0o600)
	keyFile := filepath.Join(dir, "acme.key")
	code, stdout, stderr := runCmd("control", "-store-file", filepath.Join(dir, "store.json"), "-admin-token-file", tok,
		"-acme-directory", "https://user:pw@acme.invalid/directory?x=1", "-acme-account-key-file", keyFile, "-crypto-report")
	if code != exitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	it := reportItem(t, decodeReport(t, stdout), "acme_account_key")
	if !strings.Contains(it.Reason, "a start creates") || it.Algorithm != "ECDSA" || !strings.Contains(it.UsedFor, "https://acme.invalid/directory") ||
		strings.Contains(it.UsedFor, "user:pw") || strings.Contains(it.UsedFor, "x=1") {
		t.Errorf("acme_account_key = %+v", it)
	}
	if _, err := os.Stat(keyFile); !os.IsNotExist(err) {
		t.Errorf("the report created the ACME key (err %v)", err)
	}
	// A directory URL the issuer refuses fails as a start does.
	code, _, stderr = runCmd("control", "-store-file", filepath.Join(dir, "store.json"), "-admin-token-file", tok,
		"-acme-directory", "ftp://acme.invalid/directory", "-acme-account-key-file", keyFile, "-crypto-report")
	if code != exitFail || !strings.Contains(stderr, "invalid ACME directory URL") {
		t.Errorf("ftp directory: exit %d: %s", code, stderr)
	}
}

// The pending key of an interrupted ACME account key rollover: the offline
// report shows it next to the key, and without the key it fails as a start
// does (TestControlRefusesMissingKeyWithPending), with the same text. It
// touches neither file.
func TestControlCryptoReportPendingACMEKey(t *testing.T) {
	dir := t.TempDir()
	tok := writeFile(t, filepath.Join(dir, "admin-token"), "admin-secret-token-0123456789abcdef\n", 0o600)
	keyFile := filepath.Join(dir, "acme.key")
	key, err := certs.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pemBytes, err := certs.EncodeKeyPEM(key)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, keyFile, string(pemBytes), 0o600)
	args := []string{"control", "-listen", "127.0.0.1:0", "-store-file", filepath.Join(dir, "store.json"), "-admin-token-file", tok,
		"-acme-directory", "https://127.0.0.1:1/directory", "-acme-account-key-file", keyFile}
	report := append(slices.Clone(args), "-crypto-report")
	item := func() control.CryptoItem {
		t.Helper()
		code, stdout, stderr := runCmd(report...)
		if code != exitOK {
			t.Fatalf("exit %d: %s", code, stderr)
		}
		return reportItem(t, decodeReport(t, stdout), "acme_account_key")
	}
	if it := item(); it.Status != control.CryptoOK || strings.Contains(it.Reason, "pending") {
		t.Errorf("without a pending key: %+v", it)
	}

	writeFile(t, keyFile+".pending", "pending key\n", 0o600)
	before := dirState(t, dir)
	if it := item(); it.Status != control.CryptoWarn || it.Fingerprint == "" || !strings.Contains(it.Reason, "a key rollover is pending ("+keyFile+".pending)") {
		t.Errorf("with a pending key: %+v", it)
	}
	if after := dirState(t, dir); after != before {
		t.Fatalf("the report changed files:\n%s\nwas\n%s", after, before)
	}

	if err := os.Remove(keyFile); err != nil {
		t.Fatal(err)
	}
	before = dirState(t, dir)
	code, stdout, stderr := runCmd(report...)
	const why = "does not exist but "
	if code != exitFail || stdout != "" || !strings.Contains(stderr, keyFile+" "+why+keyFile+".pending does (an interrupted account key rollover)") {
		t.Errorf("without the key: exit %d, stdout %q, stderr %s", code, stdout, stderr)
	}
	if after := dirState(t, dir); after != before {
		t.Fatalf("the report changed files:\n%s\nwas\n%s", after, before)
	}
	reason := func(stderr string) string { _, r, _ := strings.Cut(stderr, "-acme-account-key-file"); return r }
	startCode, _, startErr := runCmd(args...)
	if startCode != code || reason(startErr) != reason(stderr) {
		t.Errorf("a start: exit %d %q; the report: exit %d %q", startCode, startErr, code, stderr)
	}
}

// A dev CA that ends within DevCAWarnBefore: a start logs one WARN line
// with its end, and the report rates it warn; a fresh dev CA logs nothing.
func TestControlDevCAExpiryWarning(t *testing.T) {
	dir := t.TempDir()
	tok := writeFile(t, filepath.Join(dir, "admin-token"), "admin-secret-token-0123456789abcdef\n", 0o600)
	storeFile := filepath.Join(dir, "store.json")
	certPEM, keyPEM, err := certs.GenerateCA("old dev CA", 100*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]string{"cert_pem": string(certPEM), "key_pem": string(keyPEM)})
	st, err := store.OpenFile(storeFile)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Update(context.Background(), func(tx store.Tx) error {
		return store.Create(tx, model.KindSystem, &model.SystemItem{Meta: model.Meta{ID: "devca"}, Data: raw})
	}); err != nil {
		t.Fatal(err)
	}
	st.Close()
	flags := []string{"control", "-listen", "127.0.0.1:0", "-store-file", storeFile, "-admin-token-file", tok, "-dev-ca"}
	cp := start(t, flags...)
	m := cp.waitFor(cp.err, regexp.MustCompile(`level=WARN msg="the dev CA certificate expires in (\d+) days \(on [0-9-]+\); there is no make-before-break rotation[^"]*" not_after=\S+ days_left=(\d+)`))
	if m[1] != m[2] || (m[1] != "99" && m[1] != "100") {
		t.Errorf("warning %q", m[0])
	}
	cp.waitFor(cp.err, regexp.MustCompile(`msg="control plane serving"`))
	if code := cp.stop(); code != exitOK {
		t.Fatalf("control exited %d", code)
	}
	code, stdout, stderr := runCmd(append(flags, "-crypto-report")...)
	if code != exitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if it := reportItem(t, decodeReport(t, stdout), "dev_ca"); it.Status != control.CryptoWarn || !strings.Contains(it.Reason, "expires in") {
		t.Errorf("dev_ca = %+v", it)
	}

	// A new dev CA (ten years) logs no warning.
	dir2 := t.TempDir()
	cp = start(t, "control", "-listen", "127.0.0.1:0", "-store-file", filepath.Join(dir2, "store.json"), "-admin-token-file", tok, "-dev-ca")
	cp.waitFor(cp.err, regexp.MustCompile(`msg="control plane serving"`))
	cp.stop()
	if strings.Contains(cp.err.String(), "the dev CA certificate expires") {
		t.Errorf("a new dev CA warned:\n%s", cp.err.String())
	}
}
