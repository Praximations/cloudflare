package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edge"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// unknownOID is an algorithm OID no Go release knows (a private arc).
var unknownOID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 55555, 1, 2}

func pemOf(t *testing.T, typ string, der []byte) []byte {
	t.Helper()
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
}

// Trust files of an algorithm the edge cannot verify are refused with an
// error naming the algorithm (or its OID when Go cannot parse the key).
func TestTrustedKeyFileAlgorithms(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	mlKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	spki := func(pub any) []byte {
		der, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		return pemOf(t, pemPublicKey, der)
	}
	unknown, err := asn1.Marshal(struct {
		Algorithm pkixAlgorithm
		PublicKey asn1.BitString
	}{pkixAlgorithm{Algorithm: unknownOID}, asn1.BitString{Bytes: make([]byte, 32), BitLength: 256}})
	if err != nil {
		t.Fatal(err)
	}
	badEd25519, _ := asn1.Marshal(struct {
		Algorithm pkixAlgorithm
		PublicKey asn1.BitString
	}{pkixAlgorithm{Algorithm: asn1.ObjectIdentifier{1, 3, 101, 112}}, asn1.BitString{Bytes: make([]byte, 31), BitLength: 248}})
	_, _, edPEM, err := generateSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	_, privPEM, _, _ := generateSigningKey()

	for _, tc := range []struct {
		name string
		pem  []byte
		want string // "" = accepted
	}{
		{"ed25519", edPEM, ""},
		{"RSA", spki(&rsaKey.PublicKey), "unsupported trusted key algorithm RSA"},
		{"ECDSA", spki(&ecKey.PublicKey), "unsupported trusted key algorithm ECDSA P-256"},
		{"ML-DSA-65 (not verified by this build)", spki(mlKey.PublicKey()), "unsupported trusted key algorithm ML-DSA-65"},
		{"unknown OID", pemOf(t, pemPublicKey, unknown), "algorithm OID 1.3.6.1.4.1.55555.1.2"},
		{"malformed ed25519", pemOf(t, pemPublicKey, badEd25519), "algorithm OID 1.3.101.112"},
		{"garbage DER", pemOf(t, pemPublicKey, []byte{1, 2, 3}), "malformed trusted key"},
		{"private key", privPEM, "private key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k, err := parsePublicKey(tc.pem)
			if tc.want == "" {
				if err != nil || k.Alg != edgeconfig.AlgEd25519 {
					t.Fatalf("parsePublicKey = %+v, %v", k, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("parsePublicKey: %v, want an error containing %q", err, tc.want)
			}
			// loadTrustedKeys fails the same way, naming the file.
			path := writeFile(t, filepath.Join(t.TempDir(), "k.pub"), string(tc.pem), 0o644)
			if _, err := loadTrustedKeys([]string{path}); err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), path) {
				t.Fatalf("loadTrustedKeys: %v", err)
			}
		})
	}

	// `platform edge` refuses to start with such a file, before it
	// contacts its control plane.
	dir := t.TempDir()
	rsaFile := writeFile(t, filepath.Join(dir, "rsa.pub"), string(spki(&rsaKey.PublicKey)), 0o644)
	token := writeFile(t, filepath.Join(dir, "token"), "edge-token\n", 0o600)
	code, _, stderr := runCmd("edge", "-control", "http://127.0.0.1:1", "-token-file", token, "-edge-id", "e1", "-state-dir", filepath.Join(dir, "state"),
		"-trusted-key-file", rsaFile, "-http", "", "-https", "", "-dns", "", "-tunnel", "", "-admin", "")
	if code != exitFail || !strings.Contains(stderr, "unsupported trusted key algorithm RSA") {
		t.Fatalf("edge with an RSA trust file: exit %d\n%s", code, stderr)
	}
	// Two files of the same key are one trusted key.
	edFile := writeFile(t, filepath.Join(dir, "ed.pub"), string(edPEM), 0o644)
	keys, err := loadTrustedKeys([]string{edFile, edFile})
	if err != nil || len(keys) != 1 || !slices.Equal(keys.Algorithms(), []string{edgeconfig.AlgEd25519}) {
		t.Fatalf("loadTrustedKeys twice the same key: %v, %v", keys, err)
	}
}

// pkixAlgorithm is pkix.AlgorithmIdentifier without parameters.
type pkixAlgorithm = pkix.AlgorithmIdentifier

// Signing key files follow the same rules.
func TestSigningKeyFileAlgorithms(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	mlKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	pkcs8 := func(k any) []byte {
		der, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		return pemOf(t, pemPrivateKey, der)
	}
	unknown, err := asn1.Marshal(struct {
		Version    int
		Algorithm  pkixAlgorithm
		PrivateKey []byte
	}{0, pkixAlgorithm{Algorithm: unknownOID}, make([]byte, 34)})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		pem  []byte
		want string
	}{
		{"RSA", pkcs8(rsaKey), "unsupported signing key algorithm RSA"},
		{"ML-DSA-65", pkcs8(mlKey), "unsupported signing key algorithm ML-DSA-65"},
		{"unknown OID", pemOf(t, pemPrivateKey, unknown), "algorithm OID 1.3.6.1.4.1.55555.1.2"},
		{"garbage DER", pemOf(t, pemPrivateKey, []byte{1, 2, 3}), "malformed signing key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseSigningKey(tc.pem)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("parseSigningKey: %v, want an error containing %q", err, tc.want)
			}
		})
	}
}

func TestKeygenPrintsAlgorithm(t *testing.T) {
	out := filepath.Join(t.TempDir(), "signing.key")
	code, stdout, stderr := runCmd("keygen", "-out", out)
	if code != exitOK {
		t.Fatalf("keygen: exit %d: %s", code, stderr)
	}
	m := regexp.MustCompile(`(?m)^key id:     ([0-9a-f]{16}) \(ed25519\)$`).FindStringSubmatch(stdout)
	if m == nil {
		t.Fatalf("no key id with its algorithm:\n%s", stdout)
	}
	b := readFileT(t, out+".pub")
	k, err := parsePublicKey(b)
	if err != nil {
		t.Fatal(err)
	}
	if id := edgeconfig.KeyID(k.Pub.(ed25519.PublicKey)); id != m[1] {
		t.Fatalf("printed key id %s, want %s", m[1], id)
	}
}

// check-config reports each signature (trusted? valid?), the trust set's
// algorithms and what the signature policy decides.
func TestCheckConfigSignatureReport(t *testing.T) {
	dir := t.TempDir()
	priv, _, pubPEM, err := generateSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	_, _, otherPEM, _ := generateSigningKey()
	pub := writeFile(t, filepath.Join(dir, "k.pub"), string(pubPEM), 0o644)
	other := writeFile(t, filepath.Join(dir, "other.pub"), string(otherPEM), 0o644)
	signed := publishedConfig(t, []ed25519.PrivateKey{priv})
	unsigned := publishedConfig(t, nil)
	id := edgeconfig.KeyID(priv.Public().(ed25519.PublicKey))

	type report struct {
		OK                bool                        `json:"ok"`
		Verified          bool                        `json:"verified"`
		SignatureKeyIDs   []string                    `json:"signature_key_ids"`
		Signatures        []edgeconfig.SignatureCheck `json:"signatures"`
		TrustedAlgorithms []string                    `json:"trusted_algorithms"`
		SignaturePolicy   string                      `json:"signature_policy"`
		MissingAlgorithms []string                    `json:"missing_algorithms"`
	}
	ed := []string{edgeconfig.AlgEd25519}
	for _, tc := range []struct {
		name string
		args []string
		want report
	}{
		{"signed, trusted key", []string{"-config-file", signed, "-trusted-key-file", pub}, report{
			OK: true, Verified: true, SignatureKeyIDs: []string{id},
			Signatures:        []edgeconfig.SignatureCheck{{KeyID: id, Alg: edgeconfig.AlgEd25519, Trusted: true, Valid: true}},
			TrustedAlgorithms: ed, SignaturePolicy: policyAccepted,
		}},
		{"signed, untrusted key", []string{"-config-file", signed, "-trusted-key-file", other}, report{
			SignatureKeyIDs:   []string{id},
			Signatures:        []edgeconfig.SignatureCheck{{KeyID: id, Alg: edgeconfig.AlgEd25519}},
			TrustedAlgorithms: ed, SignaturePolicy: policyRejected, MissingAlgorithms: ed,
		}},
		{"signed, no keys", []string{"-config-file", signed}, report{
			OK: true, SignatureKeyIDs: []string{id},
			Signatures:      []edgeconfig.SignatureCheck{{KeyID: id, Alg: edgeconfig.AlgEd25519}},
			SignaturePolicy: policyNotChecked,
		}},
		{"unsigned, trusted key", []string{"-config-file", unsigned, "-trusted-key-file", pub}, report{
			TrustedAlgorithms: ed, SignaturePolicy: policyRejected, MissingAlgorithms: ed,
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, stdout, _ := runCmd(append([]string{"check-config"}, tc.args...)...)
			var got report
			if err := json.Unmarshal([]byte(stdout), &got); err != nil {
				t.Fatalf("not a JSON report: %v\n%s", err, stdout)
			}
			if got.OK != tc.want.OK || got.Verified != tc.want.Verified || got.SignaturePolicy != tc.want.SignaturePolicy ||
				!slices.Equal(got.SignatureKeyIDs, tc.want.SignatureKeyIDs) || !slices.Equal(got.Signatures, tc.want.Signatures) ||
				!slices.Equal(got.TrustedAlgorithms, tc.want.TrustedAlgorithms) || !slices.Equal(got.MissingAlgorithms, tc.want.MissingAlgorithms) {
				t.Fatalf("report %+v\nwant   %+v\n%s", got, tc.want, stdout)
			}
		})
	}
	// An unreadable file has no signature report.
	_, stdout, _ := runCmd("check-config", "-config-file", filepath.Join(dir, "missing.json"), "-trusted-key-file", pub)
	if strings.Contains(stdout, "signature_policy") {
		t.Fatalf("signature report for a missing file:\n%s", stdout)
	}
}

// The preflight documented for changing trust files (and named by the
// edge's lkg_untrusted warning): before an edge restarts with new trust
// files, check-config against its last-known-good file (<state-dir>/
// lkg.json, written like any config file) with every new file must report
// signature_policy "accepted". A trust set the LKG cannot satisfy is
// rejected, naming the missing algorithm, with exit 1: an edge restarted
// with it would serve nothing (lkg_untrusted) until the control plane
// signs with the new keys.
func TestCheckConfigPreflightOnLKG(t *testing.T) {
	dir := t.TempDir()
	oldPriv, _, oldPEM, err := generateSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	_, _, newPEM, err := generateSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	oldPub := writeFile(t, filepath.Join(dir, "old.pub"), string(oldPEM), 0o644)
	newPub := writeFile(t, filepath.Join(dir, "new.pub"), string(newPEM), 0o644)
	cfg, err := configsync.ReadFile(publishedConfig(t, []ed25519.PrivateKey{oldPriv}))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "state"), 0o700); err != nil {
		t.Fatal(err)
	}
	lkg := filepath.Join(dir, "state", "lkg.json") // edge.Options.StateDir's last-known-good file
	if err := configsync.WriteFile(lkg, cfg); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		trust   []string
		code    int
		policy  string
		missing []string
	}{
		{"key added, old key kept (make-before-break)", []string{oldPub, newPub}, exitOK, policyAccepted, nil},
		{"old key removed before the control plane signs with the new one", []string{newPub}, exitFail, policyRejected, []string{edgeconfig.AlgEd25519}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := []string{"check-config", "-config-file", lkg}
			for _, f := range tc.trust {
				args = append(args, "-trusted-key-file", f)
			}
			code, stdout, stderr := runCmd(args...)
			var got struct {
				SignaturePolicy   string   `json:"signature_policy"`
				MissingAlgorithms []string `json:"missing_algorithms"`
			}
			if err := json.Unmarshal([]byte(stdout), &got); err != nil {
				t.Fatalf("not a JSON report: %v\n%s%s", err, stdout, stderr)
			}
			if code != tc.code || got.SignaturePolicy != tc.policy || !slices.Equal(got.MissingAlgorithms, tc.missing) {
				t.Fatalf("exit %d, %+v; want exit %d, policy %s, missing %v\n%s", code, got, tc.code, tc.policy, tc.missing, stdout)
			}
		})
	}
}

var reEdgeAdmin = regexp.MustCompile(`msg="edge starting" .* admin=(\S+)`)

// `platform edge -control ...` without -trusted-key-file raises
// unsigned_config; with a trusted key, or from a config file, it does not.
func TestEdgeUnsignedConfigAlarm(t *testing.T) {
	dir := t.TempDir()
	_, _, pubPEM, err := generateSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	pub := writeFile(t, filepath.Join(dir, "k.pub"), string(pubPEM), 0o644)
	token := writeFile(t, filepath.Join(dir, "token"), "edge-token\n", 0o600)
	// A control plane that is never reachable: the listener is closed.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	down := "http://" + ln.Addr().String()
	ln.Close()
	configFile := publishedConfig(t, nil)

	for _, tc := range []struct {
		name string
		args []string
		want bool
	}{
		{"control plane, no trusted keys", []string{"-control", down, "-token-file", token}, true},
		{"control plane, trusted key", []string{"-control", down, "-token-file", token, "-trusted-key-file", pub}, false},
		{"config file, no trusted keys", []string{"-config-file", configFile}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{"edge", "-edge-id", "e1", "-state-dir", filepath.Join(t.TempDir(), "state"),
				"-http", "", "-https", "", "-dns", "", "-tunnel", "", "-admin", "127.0.0.1:0"}, tc.args...)
			p := start(t, args...)
			admin := p.waitFor(p.err, reEdgeAdmin)[1]
			var st struct {
				Alarms []string `json:"alarms"`
			}
			resp, err := http.Get("http://" + admin + "/status")
			if err != nil {
				t.Fatal(err)
			}
			err = json.NewDecoder(resp.Body).Decode(&st)
			resp.Body.Close()
			if err != nil {
				t.Fatal(err)
			}
			if got := slices.Contains(st.Alarms, edge.AlarmUnsignedConfig); got != tc.want {
				t.Fatalf("alarms %v, want unsigned_config %v", st.Alarms, tc.want)
			}
			if code := p.stop(); code != exitOK {
				t.Fatalf("edge exited %d\n%s", code, p.err.String())
			}
		})
	}
}

func readFileT(t *testing.T, path string) []byte {
	t.Helper()
	b, err := readBoundedFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
