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
	"fmt"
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
	ml44, _ := mldsa.GenerateKey(mldsa.MLDSA44())
	ml87, _ := mldsa.GenerateKey(mldsa.MLDSA87())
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
		{"ML-DSA-65", spki(mlKey.PublicKey()), ""},
		{"RSA", spki(&rsaKey.PublicKey), "unsupported trusted key algorithm RSA"},
		{"ECDSA", spki(&ecKey.PublicKey), "unsupported trusted key algorithm ECDSA P-256"},
		// mldsa-sign: ML-DSA-65 is verified now; the other parameter sets
		// are not (it was "ML-DSA-65 (not verified by this build)").
		{"ML-DSA-44", spki(ml44.PublicKey()), "unsupported trusted key algorithm ML-DSA-44 (ML-DSA trust files must hold an ML-DSA-65 key"},
		{"ML-DSA-87", spki(ml87.PublicKey()), "unsupported trusted key algorithm ML-DSA-87 (ML-DSA trust files must hold an ML-DSA-65 key"},
		{"unknown OID", pemOf(t, pemPublicKey, unknown), "algorithm OID 1.3.6.1.4.1.55555.1.2"},
		{"malformed ed25519", pemOf(t, pemPublicKey, badEd25519), "algorithm OID 1.3.101.112"},
		{"garbage DER", pemOf(t, pemPublicKey, []byte{1, 2, 3}), "malformed trusted key"},
		{"private key", privPEM, "private key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k, err := parsePublicKey(tc.pem)
			if tc.want == "" {
				want := edgeconfig.AlgEd25519
				if strings.HasPrefix(tc.name, "ML-DSA") {
					want = edgeconfig.AlgMLDSA65
				}
				if err != nil || k.Alg != want {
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
	ml44, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	ml87, _ := mldsa.GenerateKey(mldsa.MLDSA87())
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
		// mldsa-sign: ML-DSA-65 keys sign now (TestMLDSASigningKeyFiles);
		// the other parameter sets do not (it was "ML-DSA-65").
		{"ML-DSA-44", pkcs8(ml44), "unsupported signing key algorithm ML-DSA-44 (ML-DSA signing keys must be ML-DSA-65"},
		{"ML-DSA-87", pkcs8(ml87), "unsupported signing key algorithm ML-DSA-87 (ML-DSA signing keys must be ML-DSA-65"},
		{"unknown OID", pemOf(t, pemPrivateKey, unknown), "algorithm OID 1.3.6.1.4.1.55555.1.2"},
		{"garbage DER", pemOf(t, pemPrivateKey, []byte{1, 2, 3}), "malformed signing key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := parseSigner(tc.pem) // the -signing-key-file parser
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("parseSigner: %v, want an error containing %q", err, tc.want)
			}
			if _, err := parseSigningKey(tc.pem); err == nil || !strings.Contains(err.Error(), tc.want) {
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

// The test-only second signature algorithm stands for a new algorithm
// (ML-DSA) in the trust policy tests below.
func init() { edgeconfig.RegisterTestAlgorithm() }

// check-config's trust policy report: per trusted algorithm whether it is
// required, signed and verified, and for one that is not required whether
// the config would still be accepted if it were; signature_policy
// decides with the required algorithms only (default ed25519), so a new
// algorithm's key never turns it to rejected (GOAL 1 preflight).
func TestCheckConfigAlgorithmReport(t *testing.T) {
	priv, _, _, err := generateSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := configsync.ReadFile(publishedConfig(t, []ed25519.PrivateKey{priv}))
	if err != nil {
		t.Fatal(err)
	}
	testKey := edgeconfig.TestHMACKey("second algorithm")
	keys := edgeconfig.NewKeys(priv.Public().(ed25519.PublicKey))
	if _, err := keys.Add(edgeconfig.AlgTestHMAC, testKey); err != nil {
		t.Fatal(err)
	}
	dual := *cfg
	dual.Signatures = slices.Clone(cfg.Signatures)
	if err := edgeconfig.SignWith(&dual, edgeconfig.NewTestHMACSigner(testKey)); err != nil {
		t.Fatal(err)
	}
	// Signed with the new algorithm alone (what a forger of ed25519 would
	// need to get accepted once ed25519 no longer counted).
	newOnly := *cfg
	newOnly.Signatures = nil
	if err := edgeconfig.SignWith(&newOnly, edgeconfig.NewTestHMACSigner(testKey)); err != nil {
		t.Fatal(err)
	}
	yes, no := true, false
	ed := func(req, ok bool) sigAlgReport {
		r := sigAlgReport{AlgCheck: edgeconfig.AlgCheck{Alg: edgeconfig.AlgEd25519, Required: req, Signed: true, Verified: ok}}
		if !req {
			r.AcceptedIfRequired = &ok
		}
		return r
	}
	tst := func(req, signed bool, ifRequired *bool) sigAlgReport {
		return sigAlgReport{AlgCheck: edgeconfig.AlgCheck{Alg: edgeconfig.AlgTestHMAC, Required: req, Signed: signed, Verified: signed}, AcceptedIfRequired: ifRequired}
	}
	for _, tc := range []struct {
		name     string
		cfg      *edgeconfig.Config
		required []string
		policy   string
		missing  []string
		algs     []sigAlgReport
	}{
		{"new algorithm trusted, not signed yet", cfg, nil, policyAccepted, []string{edgeconfig.AlgTestHMAC},
			[]sigAlgReport{ed(true, true), tst(false, false, &no)}},
		{"new algorithm trusted, dual-signed", &dual, nil, policyAccepted, nil,
			[]sigAlgReport{ed(true, true), tst(false, true, &yes)}},
		{"new algorithm required, not signed yet", cfg, []string{edgeconfig.AlgEd25519, edgeconfig.AlgTestHMAC}, policyRejected, []string{edgeconfig.AlgTestHMAC},
			[]sigAlgReport{ed(true, true), tst(true, false, nil)}},
		{"new algorithm required, dual-signed", &dual, []string{edgeconfig.AlgEd25519, edgeconfig.AlgTestHMAC}, policyAccepted, nil,
			[]sigAlgReport{ed(true, true), tst(true, true, nil)}},
		// Review finding trust-split-1: naming only the new algorithm keeps
		// ed25519 required while an ed25519 key is trusted.
		{"only the new algorithm named, ed25519 trusted, dual-signed", &dual, []string{edgeconfig.AlgTestHMAC}, policyAccepted, nil,
			[]sigAlgReport{ed(true, true), tst(true, true, nil)}},
		{"only the new algorithm named, ed25519 trusted, signed with the new algorithm alone", &newOnly, []string{edgeconfig.AlgTestHMAC}, policyRejected, []string{edgeconfig.AlgEd25519},
			[]sigAlgReport{{AlgCheck: edgeconfig.AlgCheck{Alg: edgeconfig.AlgEd25519, Required: true}}, tst(true, true, nil)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := edgeconfig.NewTrustPolicy(keys, tc.required)
			if err != nil {
				t.Fatal(err)
			}
			var res checkResult
			verr := res.checkSignatures(tc.cfg, p)
			wantRequired := []string{edgeconfig.AlgEd25519}
			if slices.Contains(tc.required, edgeconfig.AlgTestHMAC) {
				wantRequired = append(wantRequired, edgeconfig.AlgTestHMAC)
			}
			if res.SignaturePolicy != tc.policy || (verr == nil) != (tc.policy == policyAccepted) || !slices.Equal(res.MissingAlgorithms, tc.missing) ||
				!slices.Equal(res.RequiredAlgorithms, wantRequired) || len(res.Algorithms) != len(tc.algs) {
				t.Fatalf("policy %s (%v), missing %v, required %v, %d algorithms; want %s, %v",
					res.SignaturePolicy, verr, res.MissingAlgorithms, res.RequiredAlgorithms, len(res.Algorithms), tc.policy, tc.missing)
			}
			for i, got := range res.Algorithms {
				want := tc.algs[i]
				if got.AlgCheck != want.AlgCheck || (got.AcceptedIfRequired == nil) != (want.AcceptedIfRequired == nil) ||
					(got.AcceptedIfRequired != nil && *got.AcceptedIfRequired != *want.AcceptedIfRequired) {
					t.Fatalf("algorithm %d: %+v (if required %v), want %+v (if required %v)", i, got.AlgCheck, ptrBool(got.AcceptedIfRequired), want.AlgCheck, ptrBool(want.AcceptedIfRequired))
				}
			}
			// The JSON names the fields as documented.
			b, err := json.Marshal(res.Algorithms[1])
			if err != nil {
				t.Fatal(err)
			}
			for _, k := range []string{`"alg":`, `"required":`, `"signed":`, `"verified":`} {
				if !strings.Contains(string(b), k) {
					t.Fatalf("algorithm JSON %s lacks %s", b, k)
				}
			}
			if strings.Contains(string(b), "accepted_if_required") != (tc.algs[1].AcceptedIfRequired != nil) {
				t.Fatalf("algorithm JSON %s", b)
			}
		})
	}
}

func ptrBool(b *bool) string {
	if b == nil {
		return "unset"
	}
	return fmt.Sprint(*b)
}

// -require-sig-alg: check-config reports with it; an algorithm without a
// trusted key, an unknown one, or any without -trusted-key-file is an
// error of check-config and of `platform edge` alike, at start (the edge
// never contacts its control plane).
func TestRequireSigAlgFlag(t *testing.T) {
	dir := t.TempDir()
	priv, _, pubPEM, err := generateSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	pub := writeFile(t, filepath.Join(dir, "k.pub"), string(pubPEM), 0o644)
	signed := publishedConfig(t, []ed25519.PrivateKey{priv})
	code, stdout, stderr := runCmd("check-config", "-config-file", signed, "-trusted-key-file", pub, "-require-sig-alg", "ed25519")
	var rep struct {
		SignaturePolicy    string         `json:"signature_policy"`
		RequiredAlgorithms []string       `json:"required_algorithms"`
		Algorithms         []sigAlgReport `json:"algorithms"`
	}
	if err := json.Unmarshal([]byte(stdout), &rep); err != nil || code != exitOK || rep.SignaturePolicy != policyAccepted ||
		!slices.Equal(rep.RequiredAlgorithms, []string{edgeconfig.AlgEd25519}) || len(rep.Algorithms) != 1 || !rep.Algorithms[0].Verified {
		t.Fatalf("check-config -require-sig-alg ed25519: exit %d, %+v, %v\n%s%s", code, rep, err, stdout, stderr)
	}
	token := writeFile(t, filepath.Join(dir, "token"), "edge-token\n", 0o600)
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"required algorithm without a trusted key", []string{"-trusted-key-file", pub, "-require-sig-alg", edgeconfig.AlgTestHMAC},
			"-require-sig-alg: edgeconfig: algorithm test-hmac-sha256 is required, but no test-hmac-sha256 key is trusted (trusted: ed25519)"},
		{"unknown algorithm", []string{"-trusted-key-file", pub, "-require-sig-alg", "rsa"}, `rsa\": unsupported signature algorithm`},
		{"no trusted keys", []string{"-require-sig-alg", "ed25519"}, "algorithm ed25519 is required, but no key is trusted"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, _, stderr := runCmd(append([]string{"check-config", "-config-file", signed}, tc.args...)...)
			if code == exitOK || !strings.Contains(stderr, tc.want) {
				t.Fatalf("check-config: exit %d\n%s", code, stderr)
			}
			code, _, stderr = runCmd(append([]string{"edge", "-control", "http://127.0.0.1:1", "-token-file", token, "-edge-id", "e1", "-state-dir", filepath.Join(dir, "state"),
				"-http", "", "-https", "", "-dns", "", "-tunnel", "", "-admin", ""}, tc.args...)...)
			if code != exitFail || !strings.Contains(stderr, tc.want) {
				t.Fatalf("edge: exit %d\n%s", code, stderr)
			}
		})
	}
	// requiredSigAlgs: none means the default (nil, for edge.Options);
	// given ones come back sorted and distinct.
	keys := edgeconfig.NewKeys(priv.Public().(ed25519.PublicKey))
	if got, err := requiredSigAlgs(keys, nil); err != nil || got != nil {
		t.Fatalf("requiredSigAlgs(none) = %v, %v", got, err)
	}
	if got, err := requiredSigAlgs(keys, []string{"ed25519", "ed25519"}); err != nil || !slices.Equal(got, []string{"ed25519"}) {
		t.Fatalf("requiredSigAlgs(ed25519 twice) = %v, %v", got, err)
	}
	// Review finding trust-split-1: naming only a new algorithm while an
	// ed25519 key is trusted keeps ed25519 required (edge.Options then gets
	// both).
	if _, err := keys.Add(edgeconfig.AlgTestHMAC, edgeconfig.TestHMACKey("second algorithm")); err != nil {
		t.Fatal(err)
	}
	if got, err := requiredSigAlgs(keys, []string{edgeconfig.AlgTestHMAC}); err != nil || !slices.Equal(got, []string{edgeconfig.AlgEd25519, edgeconfig.AlgTestHMAC}) {
		t.Fatalf("requiredSigAlgs(only the new algorithm, ed25519 trusted) = %v, %v; want ed25519 kept", got, err)
	}
}
