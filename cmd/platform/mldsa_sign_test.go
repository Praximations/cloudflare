package main

import (
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Praximations/cloudflare/internal/assemble"
	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// oidMLDSA65 is id-ml-dsa-65 (NIST CSOR, RFC 9881).
var oidMLDSA65 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}

// keygenMLDSA runs `platform keygen -alg mldsa65 -out path` and returns its
// stdout.
func keygenMLDSA(t *testing.T, path string) string {
	t.Helper()
	code, stdout, stderr := runCmd("keygen", "-alg", edgeconfig.AlgMLDSA65, "-out", path)
	if code != exitOK {
		t.Fatalf("keygen -alg mldsa65: exit %d: %s", code, stderr)
	}
	return stdout
}

// `platform keygen -alg mldsa65` writes a PKCS#8 private key in the
// seed-only form and a PKIX public key, both with the id-ml-dsa-65 OID,
// with the same modes and no-overwrite rule as ed25519 keys; it prints
// the key id with its algorithm, the public key's fingerprint and the
// rollout order. The files round-trip through the -signing-key-file and
// -trusted-key-file parsers to the same key id.
func TestKeygenMLDSA65(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "mldsa.key")
	stdout := keygenMLDSA(t, out)
	for path, mode := range map[string]os.FileMode{out: 0o600, out + ".pub": 0o644} {
		fi, err := os.Stat(path)
		if err != nil || fi.Mode().Perm() != mode {
			t.Fatalf("%s: %v mode %v, want %v", path, err, fi.Mode().Perm(), mode)
		}
	}
	privPEM, pubPEM := readFileT(t, out), readFileT(t, out+".pub")

	// The private key: PKCS#8 v0, id-ml-dsa-65 without parameters, and
	// privateKey = [0] IMPLICIT OCTET STRING (SIZE 32), the seed alone.
	block, rest := pem.Decode(privPEM)
	if block == nil || block.Type != pemPrivateKey || len(strings.TrimSpace(string(rest))) != 0 {
		t.Fatalf("private key file is not one %q PEM block", pemPrivateKey)
	}
	var info struct {
		Version    int
		Algorithm  pkix.AlgorithmIdentifier
		PrivateKey []byte
	}
	if r, err := asn1.Unmarshal(block.Bytes, &info); err != nil || len(r) != 0 {
		t.Fatalf("PKCS#8: %v (%d trailing bytes)", err, len(r))
	}
	if info.Version != 0 || !info.Algorithm.Algorithm.Equal(oidMLDSA65) || len(info.Algorithm.Parameters.FullBytes) != 0 {
		t.Fatalf("PKCS#8 version %d, algorithm %v %x", info.Version, info.Algorithm.Algorithm, info.Algorithm.Parameters.FullBytes)
	}
	if len(info.PrivateKey) != 2+mldsa.PrivateKeySize || info.PrivateKey[0] != 0x80 || info.PrivateKey[1] != mldsa.PrivateKeySize {
		t.Fatalf("private key is not the seed-only form: %d bytes, tag %#x", len(info.PrivateKey), info.PrivateKey[0])
	}
	// The public key: SubjectPublicKeyInfo with the same OID and the
	// 1952-byte FIPS 204 encoding.
	pblock, _ := pem.Decode(pubPEM)
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if pblock == nil || pblock.Type != pemPublicKey {
		t.Fatal("public key file is not a PUBLIC KEY PEM block")
	}
	if _, err := asn1.Unmarshal(pblock.Bytes, &spki); err != nil || !spki.Algorithm.Algorithm.Equal(oidMLDSA65) || len(spki.PublicKey.Bytes) != mldsa.MLDSA65PublicKeySize {
		t.Fatalf("SPKI: %v, %v, %d bytes", err, spki.Algorithm.Algorithm, len(spki.PublicKey.Bytes))
	}

	// Round trip: the seed gives the public key of the .pub file, and both
	// parsers agree on the key id that keygen printed.
	seedKey, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), info.PrivateKey[2:])
	if err != nil || !slices.Equal(seedKey.PublicKey().Bytes(), spki.PublicKey.Bytes) {
		t.Fatalf("the seed does not give the public key: %v", err)
	}
	k, s, err := parseSigner(privPEM)
	if err != nil || s.Alg() != edgeconfig.AlgMLDSA65 {
		t.Fatalf("parseSigner: %v", err)
	}
	if _, ok := k.(*mldsa.PrivateKey); !ok {
		t.Fatalf("parseSigner returned a %T", k)
	}
	tk, err := parsePublicKey(pubPEM)
	if err != nil || tk.Alg != edgeconfig.AlgMLDSA65 {
		t.Fatalf("parsePublicKey: %+v, %v", tk, err)
	}
	id, err := edgeconfig.KeyIDFor(tk.Alg, tk.Pub)
	if err != nil || id != s.KeyID() {
		t.Fatalf("trusted key id %s, signing key id %s (%v)", id, s.KeyID(), err)
	}
	fp, _ := edgeconfig.PublicKeyFingerprint(tk.Alg, tk.Pub)
	for _, want := range []string{
		"key id:     " + id + " (mldsa65)",
		"public key: " + fp + " (ML-DSA-65",
		"-signing-key-file " + out, "-trusted-key-file " + out + ".pub",
		"order:      1. control signs with it", "-require-sig-alg mldsa65 once every edge reports sig_alg_requirable:mldsa65",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout lacks %q:\n%s", want, stdout)
		}
	}
	if strings.Contains(stdout, "PRIVATE") || strings.Contains(stdout, string(pubPEM)) {
		t.Errorf("keygen printed a key:\n%s", stdout)
	}

	// Never overwrite; an unknown algorithm is a usage error (no files).
	if code, _, stderr := runCmd("keygen", "-alg", "mldsa65", "-out", out); code != exitFail || !strings.Contains(stderr, "refusing to overwrite") {
		t.Fatalf("second keygen: exit %d: %s", code, stderr)
	}
	if !slices.Equal(readFileT(t, out), privPEM) {
		t.Fatal("the key was modified")
	}
	for _, alg := range []string{"mldsa44", "ML-DSA-65", "rsa", ""} {
		bad := filepath.Join(dir, "bad-"+alg)
		if code, _, stderr := runCmd("keygen", "-alg", alg, "-out", bad); code != exitUsage || !strings.Contains(stderr, "-alg") {
			t.Errorf("keygen -alg %q: exit %d: %s", alg, code, stderr)
		}
		if _, err := os.Stat(bad); !os.IsNotExist(err) {
			t.Errorf("keygen -alg %q wrote a file", alg)
		}
	}
}

// -signing-key-file takes ed25519 and ML-DSA-65 keys: the ed25519 ones
// become control.Options.SigningKeys, the others control.Options.Signers.
// A key given twice, an ML-DSA private key in the expanded form, or an
// ML-DSA key where only ed25519 is used (platform dev) is refused with an
// error naming the file.
func TestMLDSASigningKeyFiles(t *testing.T) {
	dir := t.TempDir()
	edFile := filepath.Join(dir, "ed.key")
	if code, _, stderr := runCmd("keygen", "-out", edFile); code != exitOK {
		t.Fatal(stderr)
	}
	mlFile := filepath.Join(dir, "ml.key")
	keygenMLDSA(t, mlFile)
	log := slog.New(slog.DiscardHandler)

	ed, more, err := loadSigningKeySet(log, []string{mlFile, edFile})
	if err != nil || len(ed) != 1 || len(more) != 1 || more[0].Alg() != edgeconfig.AlgMLDSA65 {
		t.Fatalf("loadSigningKeySet(ml, ed) = %d ed25519, %d more, %v", len(ed), len(more), err)
	}
	ids := signingKeyIDs(ed, more)
	if len(ids) != 2 || ids[0] != edgeconfig.KeyID(ed[0].Public().(ed25519.PublicKey))+"(ed25519)" || ids[1] != more[0].KeyID()+"(mldsa65)" {
		t.Fatalf("signingKeyIDs = %v", ids)
	}
	if ed, more, err := loadSigningKeySet(log, []string{mlFile}); err != nil || len(ed) != 0 || len(more) != 1 {
		t.Fatalf("ML-DSA key alone: %d, %d, %v", len(ed), len(more), err)
	}
	copyFile := writeFile(t, filepath.Join(dir, "ml-copy.key"), string(readFileT(t, mlFile)), 0o600)
	if _, _, err := loadSigningKeySet(log, []string{mlFile, copyFile}); err == nil || !strings.Contains(err.Error(), copyFile) ||
		!strings.Contains(err.Error(), "the same key as "+mlFile) {
		t.Fatalf("the same ML-DSA key twice: %v", err)
	}
	if _, err := loadSigningKeys(log, []string{edFile, mlFile}); err == nil || !strings.Contains(err.Error(), "an mldsa65 key, where ed25519 keys are needed") {
		t.Fatalf("loadSigningKeys (ed25519 only) with an ML-DSA key: %v", err)
	}
	if got, err := loadSigningKeys(log, []string{edFile}); err != nil || len(got) != 1 {
		t.Fatalf("loadSigningKeys(ed25519): %d, %v", len(got), err)
	}

	// An ML-DSA-65 private key with the seed and the expanded key (what
	// some tools write by default) is not parsed by Go: the error says
	// which algorithm and how to convert it.
	block, _ := pem.Decode(readFileT(t, mlFile))
	var info struct {
		Version    int
		Algorithm  pkix.AlgorithmIdentifier
		PrivateKey []byte
	}
	if _, err := asn1.Unmarshal(block.Bytes, &info); err != nil {
		t.Fatal(err)
	}
	both, err := asn1.Marshal(struct {
		Seed     []byte
		Expanded []byte
	}{info.PrivateKey[2:], make([]byte, 4032)})
	if err != nil {
		t.Fatal(err)
	}
	info.PrivateKey = both
	der, err := asn1.Marshal(info)
	if err != nil {
		t.Fatal(err)
	}
	expanded := writeFile(t, filepath.Join(dir, "expanded.key"), string(pemOf(t, pemPrivateKey, der)), 0o600)
	if _, _, err := loadSigningKeySet(log, []string{expanded}); err == nil || !strings.Contains(err.Error(), expanded) ||
		!strings.Contains(err.Error(), "algorithm OID 2.16.840.1.101.3.4.3.18") || !strings.Contains(err.Error(), "seed-only") ||
		strings.Contains(err.Error(), "make a new key") {
		t.Fatalf("expanded ML-DSA private key: %v", err)
	}
	// The expanded-only form (an OCTET STRING, no seed) cannot be
	// converted: the error says to make a new key instead.
	expandedOnly, err := asn1.Marshal(make([]byte, 4032))
	if err != nil {
		t.Fatal(err)
	}
	info.PrivateKey = expandedOnly
	if der, err = asn1.Marshal(info); err != nil {
		t.Fatal(err)
	}
	seedless := writeFile(t, filepath.Join(dir, "expanded-only.key"), string(pemOf(t, pemPrivateKey, der)), 0o600)
	if _, _, err := loadSigningKeySet(log, []string{seedless}); err == nil || !strings.Contains(err.Error(), seedless) ||
		!strings.Contains(err.Error(), "algorithm OID 2.16.840.1.101.3.4.3.18") ||
		!strings.Contains(err.Error(), "cannot be converted") || !strings.Contains(err.Error(), "make a new key with platform keygen -alg mldsa65") {
		t.Fatalf("ML-DSA private key without seed: %v", err)
	}
	// Other ML-DSA keys x509 cannot parse (here a seed of the wrong
	// length) get no such advice.
	info.PrivateKey = append([]byte{0x80, 16}, make([]byte, 16)...)
	if der, err = asn1.Marshal(info); err != nil {
		t.Fatal(err)
	}
	if _, _, err := parseSigner(pemOf(t, pemPrivateKey, der)); err == nil || !strings.Contains(err.Error(), "algorithm OID 2.16.840.1.101.3.4.3.18") ||
		strings.Contains(err.Error(), "make a new key") {
		t.Fatalf("ML-DSA private key with a short seed: %v", err)
	}
	// x509 parses what keygen writes, and nothing else is needed to sign.
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if _, ok := k.(*mldsa.PrivateKey); err != nil || !ok {
		t.Fatalf("x509.ParsePKCS8PrivateKey: %T, %v", k, err)
	}
}

// publishedConfigSigned is publishedConfig with Signers too.
func publishedConfigSigned(t *testing.T, keys []ed25519.PrivateKey, more []edgeconfig.Signer) string {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ctl, err := assemble.NewControl(ctx, assemble.ControlConfig{
		AdminTokens: []string{"t"}, Logger: slog.New(slog.DiscardHandler),
		Options: control.Options{DevMode: true, SigningKeys: keys, Signers: more, Platform: devPlatform()},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ctl.Close()
	done := make(chan error, 1)
	go func() { done <- ctl.Run(ctx, nil, nil) }()
	defer func() { cancel(); <-done }()
	_, rev, err := ctl.Service.CreateZone(ctx, "check.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for ctl.Hub.Current() == nil || ctl.Hub.Current().Rev < uint64(rev) {
		if time.Now().After(deadline) {
			t.Fatal("no config published")
		}
		time.Sleep(10 * time.Millisecond)
	}
	path := filepath.Join(t.TempDir(), "config.json")
	if err := configsync.WriteFile(path, ctl.Hub.Current()); err != nil {
		t.Fatal(err)
	}
	return path
}

// check-config is the preflight of each step of adding ML-DSA-65, per
// algorithm: on an ed25519-only config it reports that requiring mldsa65
// would reject it (the wrong order: require before the control plane
// dual-signs; exit 1 with the requirement), and on a dual-signed config
// that it can be required; once both are required, a config without a
// valid ML-DSA signature is rejected although its ed25519 signature is
// valid.
func TestCheckConfigMLDSA65(t *testing.T) {
	dir := t.TempDir()
	edFile, mlFile := filepath.Join(dir, "ed.key"), filepath.Join(dir, "ml.key")
	if code, _, stderr := runCmd("keygen", "-out", edFile); code != exitOK {
		t.Fatal(stderr)
	}
	keygenMLDSA(t, mlFile)
	ed, more, err := loadSigningKeySet(slog.New(slog.DiscardHandler), []string{edFile, mlFile})
	if err != nil {
		t.Fatal(err)
	}
	edOnly := publishedConfigSigned(t, ed, nil)
	dual := publishedConfigSigned(t, ed, more)
	mlID := more[0].KeyID()
	if c, err := configsync.ReadFile(dual); err != nil || len(c.Signatures) != 2 || c.Signatures[1].KeyID != mlID || c.Signatures[1].Alg != edgeconfig.AlgMLDSA65 {
		t.Fatalf("dual-signed config: %v %+v", err, c)
	}

	type report struct {
		OK                 bool           `json:"ok"`
		SignaturePolicy    string         `json:"signature_policy"`
		RequiredAlgorithms []string       `json:"required_algorithms"`
		MissingAlgorithms  []string       `json:"missing_algorithms"`
		Algorithms         []sigAlgReport `json:"algorithms"`
		Error              string         `json:"error"`
	}
	trustBoth := []string{"-trusted-key-file", edFile + ".pub", "-trusted-key-file", mlFile + ".pub"}
	requireML := []string{"-require-sig-alg", edgeconfig.AlgMLDSA65}
	no, yes := false, true
	for _, tc := range []struct {
		name     string
		cfg      string
		args     []string
		code     int
		policy   string
		missing  []string
		ml       edgeconfig.AlgCheck
		ifReq    *bool
		errorHas string
	}{
		{"(b) trusted, not signed yet", edOnly, trustBoth, exitOK, policyAccepted, []string{edgeconfig.AlgMLDSA65},
			edgeconfig.AlgCheck{Alg: edgeconfig.AlgMLDSA65}, &no, ""},
		{"wrong order: required before the control plane dual-signs", edOnly, append(slices.Clone(trustBoth), requireML...), exitFail, policyRejected, []string{edgeconfig.AlgMLDSA65},
			edgeconfig.AlgCheck{Alg: edgeconfig.AlgMLDSA65, Required: true}, nil, "no signature from a trusted key"},
		{"(b) trusted, dual-signed: requirable", dual, trustBoth, exitOK, policyAccepted, nil,
			edgeconfig.AlgCheck{Alg: edgeconfig.AlgMLDSA65, Signed: true, Verified: true}, &yes, ""},
		{"(c) required, dual-signed", dual, append(slices.Clone(trustBoth), requireML...), exitOK, policyAccepted, nil,
			edgeconfig.AlgCheck{Alg: edgeconfig.AlgMLDSA65, Required: true, Signed: true, Verified: true}, nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := runCmd(append([]string{"check-config", "-config-file", tc.cfg}, tc.args...)...)
			var got report
			if err := json.Unmarshal([]byte(stdout), &got); err != nil {
				t.Fatalf("not a JSON report: %v\n%s%s", err, stdout, stderr)
			}
			wantReq := []string{edgeconfig.AlgEd25519}
			if slices.Contains(tc.args, edgeconfig.AlgMLDSA65) {
				wantReq = append(wantReq, edgeconfig.AlgMLDSA65)
			}
			if code != tc.code || got.SignaturePolicy != tc.policy || !slices.Equal(got.MissingAlgorithms, tc.missing) ||
				!slices.Equal(got.RequiredAlgorithms, wantReq) || len(got.Algorithms) != 2 || !strings.Contains(got.Error, tc.errorHas) {
				t.Fatalf("exit %d, %+v; want exit %d, policy %s, missing %v\n%s", code, got, tc.code, tc.policy, tc.missing, stdout)
			}
			if tc.errorHas != "" && !strings.Contains(got.Error, edgeconfig.AlgMLDSA65) {
				t.Fatalf("error %q does not name %s", got.Error, edgeconfig.AlgMLDSA65)
			}
			ed, ml := got.Algorithms[0], got.Algorithms[1]
			if ed.AlgCheck != (edgeconfig.AlgCheck{Alg: edgeconfig.AlgEd25519, Required: true, Signed: true, Verified: true}) || ml.AlgCheck != tc.ml ||
				(ml.AcceptedIfRequired == nil) != (tc.ifReq == nil) || (tc.ifReq != nil && *ml.AcceptedIfRequired != *tc.ifReq) {
				t.Fatalf("algorithms %+v (mldsa65 if required %s), want mldsa65 %+v (%s)", got.Algorithms, ptrBool(ml.AcceptedIfRequired), tc.ml, ptrBool(tc.ifReq))
			}
		})
	}

	// Stripped of its ML-DSA signature, the dual-signed config is rejected
	// by an edge requiring both, although its ed25519 signature is valid.
	c, err := configsync.ReadFile(dual)
	if err != nil {
		t.Fatal(err)
	}
	c.Signatures = c.Signatures[:1]
	stripped := filepath.Join(dir, "stripped.json")
	if err := configsync.WriteFile(stripped, c); err != nil {
		t.Fatal(err)
	}
	code, stdout, _ := runCmd(append(append([]string{"check-config", "-config-file", stripped}, trustBoth...), requireML...)...)
	if code != exitFail || !strings.Contains(stdout, `"signature_policy": "rejected"`) || !strings.Contains(stdout, `"missing_algorithms": [`) {
		t.Fatalf("stripped config: exit %d\n%s", code, stdout)
	}
}

// `platform control` signs with an ed25519 and an ML-DSA-65 key file (its
// start line names both with their algorithms, the rollout API lists
// both), and `platform edge` trusting both and requiring mldsa65 serves
// the configs. Key files of ML-DSA-44 are start errors of both commands.
func TestControlAndEdgeDualSign(t *testing.T) {
	dir := t.TempDir()
	adminToken := writeFile(t, filepath.Join(dir, "admin-token"), "admin-secret-token\n", 0o600)
	edFile, mlFile := filepath.Join(dir, "ed.key"), filepath.Join(dir, "ml.key")
	if code, _, stderr := runCmd("keygen", "-out", edFile); code != exitOK {
		t.Fatal(stderr)
	}
	keygenMLDSA(t, mlFile)

	// ML-DSA-44 keys: refused at start, naming the file and the algorithm.
	k44, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	priv44, pub44, err := encodeKeyPair(k44, k44.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	file44 := writeFile(t, filepath.Join(dir, "ml44.key"), string(priv44), 0o600)
	pubFile44 := writeFile(t, filepath.Join(dir, "ml44.key.pub"), string(pub44), 0o644)
	code, _, stderr := runCmd("control", "-listen", "127.0.0.1:0", "-store-file", filepath.Join(dir, "bad-store.json"),
		"-admin-token-file", adminToken, "-signing-key-file", edFile, "-signing-key-file", file44)
	if code != exitFail || !strings.Contains(stderr, file44) || !strings.Contains(stderr, "unsupported signing key algorithm ML-DSA-44") {
		t.Fatalf("control with an ML-DSA-44 key: exit %d\n%s", code, stderr)
	}
	token := writeFile(t, filepath.Join(dir, "token"), "edge-token\n", 0o600)
	code, _, stderr = runCmd("edge", "-control", "http://127.0.0.1:1", "-token-file", token, "-edge-id", "e1", "-state-dir", filepath.Join(dir, "bad-state"),
		"-trusted-key-file", edFile+".pub", "-trusted-key-file", pubFile44, "-http", "", "-https", "", "-dns", "", "-tunnel", "", "-admin", "")
	if code != exitFail || !strings.Contains(stderr, pubFile44) || !strings.Contains(stderr, "unsupported trusted key algorithm ML-DSA-44") {
		t.Fatalf("edge with an ML-DSA-44 trust file: exit %d\n%s", code, stderr)
	}

	cp := start(t, "control", "-listen", "127.0.0.1:0", "-store-file", filepath.Join(dir, "store.json"),
		"-admin-token-file", adminToken, "-signing-key-file", edFile, "-signing-key-file", mlFile, "-edge-token-file", token,
		"-rollout-lane", "immediate", "-rollout-tick", "50ms",
		"-edge-addr", "192.0.2.80", "-nameserver", "ns1.platform.test=192.0.2.53", "-nameserver", "ns2.platform.test",
		"-platform-zone", "platform.test", "-live-window", "10s")
	m := cp.waitFor(cp.err, regexp.MustCompile(`msg="control plane serving" url=(\S+) .*signing_keys=(\S+)`))
	url, logged := m[1], m[2]
	ed, more, err := loadSigningKeySet(slog.New(slog.DiscardHandler), []string{edFile, mlFile})
	if err != nil {
		t.Fatal(err)
	}
	ids := signingKeyIDs(ed, more)
	if logged != strings.Join(ids, ",") {
		t.Fatalf("start line signing_keys=%s, want %s", logged, strings.Join(ids, ","))
	}
	if strings.Contains(cp.err.String(), "published unsigned") {
		t.Fatal("control warned that configs are unsigned")
	}
	api := apiClient{t: t, base: url, token: "admin-secret-token"}
	zoneID, _ := api.id("POST", "/api/v1/zones", map[string]any{"name": "pq.test", "settings": map[string]any{"ssl_mode": "flexible"}})
	rev := api.do("POST", "/api/v1/zones/"+zoneID+"/dns_records", map[string]any{"name": "www", "type": "A", "content": "192.0.2.65"}, nil)
	var rs struct {
		SigningKeys []string `json:"signing_keys"`
		KeysSince   uint64   `json:"keys_since"`
	}
	api.do("GET", "/api/v1/config/rollout", nil, &rs)
	if !slices.Equal(rs.SigningKeys, []string{strings.TrimSuffix(ids[0], "(ed25519)"), more[0].KeyID()}) {
		t.Fatalf("rollout signing_keys %v, want %v", rs.SigningKeys, ids)
	}

	stateDir := filepath.Join(dir, "edge-state")
	edge := start(t, "edge", "-control", url, "-token-file", token, "-state-dir", stateDir, "-edge-id", "edge-pq",
		"-trusted-key-file", edFile+".pub", "-trusted-key-file", mlFile+".pub", "-require-sig-alg", edgeconfig.AlgMLDSA65,
		"-http", "", "-https", "", "-dns", "127.0.0.1:0", "-tunnel", "", "-admin", "")
	dnsAddr := edge.waitFor(edge.err, regexp.MustCompile(`msg="edge starting" .*dns=(\S+)`))[1]
	if !regexp.MustCompile(`msg="config signature policy" .*required="\[ed25519 mldsa65\]"`).MatchString(edge.err.String()) {
		t.Errorf("edge did not log its policy requiring both algorithms:\n%s", edge.err.String())
	}
	q := new(dns.Msg)
	q.SetQuestion("www.pq.test.", dns.TypeA)
	deadline := time.Now().Add(8 * time.Second)
	for {
		in, _, err := new(dns.Client).Exchange(q, dnsAddr)
		if err == nil && len(in.Answer) == 1 && in.Answer[0].(*dns.A).A.String() == "192.0.2.65" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("edge requiring mldsa65 does not serve revision %d: %v %v\n%s", rev, in, err, edge.err.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
	// Requiring mldsa65, the edge applied it: the config carries a valid
	// ML-DSA-65 signature by the trusted key.
	if strings.Contains(edge.err.String(), "config rejected") {
		t.Fatalf("the edge rejected a config:\n%s", edge.err.String())
	}
	if code := edge.stop(); code != exitOK {
		t.Fatalf("edge exited %d\n%s", code, edge.err.String())
	}
	if code := cp.stop(); code != exitOK {
		t.Fatalf("control exited %d\n%s", code, cp.err.String())
	}
}

// TestDevMLDSA: platform dev -mldsa creates an ML-DSA-65 key next to the
// ed25519 key, signs every config with both, and its edge requires both
// and applies the configs; a restart keeps the key.
func TestDevMLDSA(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	args := append(devArgs(dir), "-mldsa", "-log-level", "info")
	p := start(t, args...)
	p.waitFor(p.out, reReady)
	m := reAPI.FindStringSubmatch(p.out.String())
	for name, mode := range map[string]os.FileMode{devMLDSAKeyFile: 0o600, devMLDSAKeyFile + ".pub": 0o644} {
		fi, err := os.Stat(filepath.Join(dir, name))
		if err != nil || fi.Mode().Perm() != mode {
			t.Fatalf("%s: %v, mode %v, want %v", name, err, fi.Mode().Perm(), mode)
		}
	}
	keyPEM := mustRead(t, filepath.Join(dir, devMLDSAKeyFile))
	tk, err := parsePublicKey([]byte(mustRead(t, filepath.Join(dir, devMLDSAKeyFile+".pub"))))
	if err != nil || tk.Alg != edgeconfig.AlgMLDSA65 {
		t.Fatalf("%s.pub: %v %+v", devMLDSAKeyFile, err, tk.Alg)
	}
	mlID, err := edgeconfig.KeyIDFor(tk.Alg, tk.Pub)
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`msg="config signature policy" .*required="\[ed25519 mldsa65\]"`).MatchString(p.err.String()) {
		t.Errorf("the dev edge does not require both algorithms:\n%s", p.err.String())
	}

	api := apiClient{t: t, base: m[1], token: mustRead(t, m[2])}
	zoneID, _ := api.id("POST", "/api/v1/zones", map[string]any{"name": "pq.test", "settings": map[string]any{"ssl_mode": "flexible"}})
	rev := api.do("POST", "/api/v1/zones/"+zoneID+"/dns_records", map[string]any{"name": "www", "type": "A", "content": "192.0.2.66"}, nil)
	api.do("GET", fmt.Sprintf("/api/v1/config/status?wait_rev=%d&timeout=10s", rev), nil, nil)
	var rs struct {
		SigningKeys []string `json:"signing_keys"`
	}
	api.do("GET", "/api/v1/config/rollout", nil, &rs)
	if len(rs.SigningKeys) != 2 || rs.SigningKeys[1] != mlID {
		t.Fatalf("rollout signing_keys %v, want the ed25519 key and %s", rs.SigningKeys, mlID)
	}
	if strings.Contains(p.err.String(), "config rejected") {
		t.Fatalf("the dev edge rejected a config:\n%s", p.err.String())
	}
	if code := p.stop(); code != exitOK {
		t.Fatalf("dev exited %d\n%s", code, p.err.String())
	}

	// A restart keeps the key; the edge reloads and applies the
	// dual-signed configs.
	p = start(t, args...)
	p.waitFor(p.out, reReady)
	if mustRead(t, filepath.Join(dir, devMLDSAKeyFile)) != keyPEM {
		t.Fatal("the ML-DSA-65 key changed across a restart")
	}
	m = reAPI.FindStringSubmatch(p.out.String())
	api.base = m[1]
	rev = api.do("POST", "/api/v1/zones/"+zoneID+"/dns_records", map[string]any{"name": "api", "type": "A", "content": "192.0.2.67"}, nil)
	api.do("GET", fmt.Sprintf("/api/v1/config/status?wait_rev=%d&timeout=10s", rev), nil, nil)
	if s := p.err.String(); strings.Contains(s, "config rejected") || strings.Contains(s, "lkg_untrusted") {
		t.Fatalf("the restarted dev edge refused a config:\n%s", s)
	}
	if code := p.stop(); code != exitOK {
		t.Fatalf("dev exited %d\n%s", code, p.err.String())
	}
}
