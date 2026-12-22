package control

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/certs"
	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/store"
)

// cryptoSecretForms returns the forms a secret could leak in: raw, hex
// (lower and upper) and base64 (standard, raw, URL, raw URL). PEM text is
// also split into its base64 body lines, and its DER body is added.
func cryptoSecretForms(secret []byte) [][]byte {
	if len(secret) < 8 {
		return nil // too short to scan for without false alarms
	}
	forms := [][]byte{secret, []byte(hex.EncodeToString(secret)), []byte(strings.ToUpper(hex.EncodeToString(secret)))}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		forms = append(forms, []byte(enc.EncodeToString(secret)))
	}
	if bytes.Contains(secret, []byte("-----BEGIN")) {
		rest := secret
		for {
			var b *pem.Block
			if b, rest = pem.Decode(rest); b == nil {
				break
			}
			forms = append(forms, cryptoSecretForms(b.Bytes)...)
		}
		for _, line := range bytes.Split(secret, []byte("\n")) {
			if line = bytes.TrimSpace(line); len(line) >= 16 && !bytes.HasPrefix(line, []byte("-----")) {
				forms = append(forms, line)
			}
		}
	}
	return forms
}

// assertNoSecrets fails if out holds any form of any secret.
func assertNoSecrets(t *testing.T, what string, out []byte, secrets map[string][]byte) {
	t.Helper()
	if len(secrets) == 0 {
		t.Fatalf("%s: no secrets to scan for", what)
	}
	for _, leak := range leakedSecrets(out, secrets) {
		t.Errorf("%s holds the secret %s", what, leak)
	}
}

// leakedSecrets names the secrets out holds in any form.
func leakedSecrets(out []byte, secrets map[string][]byte) []string {
	var leaks []string
	for name, s := range secrets {
		for _, f := range cryptoSecretForms(s) {
			if bytes.Contains(out, f) {
				leaks = append(leaks, fmt.Sprintf("%s (as %.40q)", name, f))
				break
			}
		}
	}
	slices.Sort(leaks)
	return leaks
}

// The scan finds a secret in each form it looks for.
func TestLeakedSecretsFindsEveryForm(t *testing.T) {
	secret := []byte("0123456789abcdef-secret-bytes")
	k := crKey(t, elliptic.P256())
	keyPEM, _ := certs.EncodeKeyPEM(k)
	block, _ := pem.Decode(keyPEM)
	for name, out := range map[string]string{
		"raw":      string(secret),
		"hex":      hex.EncodeToString(secret),
		"HEX":      strings.ToUpper(hex.EncodeToString(secret)),
		"std":      base64.StdEncoding.EncodeToString(secret),
		"rawurl":   base64.RawURLEncoding.EncodeToString(secret),
		"in JSON":  `{"reason":"x ` + base64.URLEncoding.EncodeToString(secret) + `"}`,
		"PEM line": strings.Split(string(keyPEM), "\n")[2],
		"DER b64":  base64.StdEncoding.EncodeToString(block.Bytes),
		"DER hex":  hex.EncodeToString(block.Bytes),
	} {
		if leaks := leakedSecrets([]byte(out), map[string][]byte{"s": secret, "k": keyPEM}); len(leaks) == 0 {
			t.Errorf("%s: not found", name)
		}
	}
	if leaks := leakedSecrets([]byte("nothing here"), map[string][]byte{"s": secret, "k": keyPEM}); len(leaks) != 0 {
		t.Errorf("false alarm: %v", leaks)
	}
}

// Field classes of the stored documents the report reads
// (TestCryptoReportFieldInventory).
const (
	fieldReported   = "reported"   // the report shows it (or a count of it)
	fieldSecret     = "secret"     // private material: never decoded
	fieldDigest     = "digest"     // a digest of a credential: never shown
	fieldIrrelevant = "irrelevant" // not about keys or algorithms
)

// cryptoFieldClasses classes every JSON field of every stored type that
// holds keys, certificates or credentials. A field a later change adds
// fails TestCryptoReportFieldInventory until it is classed here (and, if
// it is reported, the report reads it); secret and digest values are then
// scanned for automatically.
var cryptoFieldClasses = map[string]string{
	"Certificate.zone_id": fieldReported, "Certificate.hostnames": fieldReported, "Certificate.source": fieldReported,
	"Certificate.issuer": fieldReported, "Certificate.status": fieldReported, "Certificate.chain_pem": fieldReported,
	"Certificate.key_pem": fieldSecret, "Certificate.not_before": fieldReported, "Certificate.not_after": fieldReported,
	"Certificate.renew_after": fieldIrrelevant, "Certificate.sha256": fieldIrrelevant, "Certificate.attempts": fieldReported,
	"Certificate.next_try": fieldIrrelevant, "Certificate.last_error": fieldIrrelevant,

	"Node.name": fieldIrrelevant, "Node.region": fieldIrrelevant, "Node.provider": fieldIrrelevant, "Node.cell": fieldIrrelevant,
	"Node.cohort": fieldIrrelevant, "Node.labels": fieldIrrelevant, "Node.addrs": fieldIrrelevant, "Node.state": fieldReported,
	"Node.weight": fieldIrrelevant, "Node.agent_version": fieldIrrelevant, "Node.token_sha256": fieldDigest,
	"Node.token_expires_at": fieldReported, "Node.enrolled_at": fieldIrrelevant,

	"JoinToken.description": fieldIrrelevant, "JoinToken.secret_sha256": fieldDigest, "JoinToken.expires_at": fieldReported,
	"JoinToken.max_uses": fieldReported, "JoinToken.uses": fieldReported, "JoinToken.defaults": fieldIrrelevant,

	"Tunnel.name": fieldIrrelevant, "Tunnel.description": fieldIrrelevant, "Tunnel.secret_sha256": fieldDigest,
	// Package tunnel-keys (read when present: crTunnelDoc).
	"Tunnel.auth": fieldReported, "Tunnel.previous_secret_sha256": fieldDigest, "Tunnel.previous_secret_expires_at": fieldReported,
	"Tunnel.previous_secret_rev": fieldIrrelevant,
	"Tunnel.keys":                fieldReported,
	"TunnelKey.id":               fieldReported, "TunnelKey.alg": fieldReported, "TunnelKey.fingerprint": fieldIrrelevant,
	"TunnelKey.public_key_pem": fieldIrrelevant, "TunnelKey.created_at": fieldIrrelevant,

	"ServiceToken.zone_id": fieldIrrelevant, "ServiceToken.name": fieldIrrelevant, "ServiceToken.secret_sha256": fieldDigest,
	"ServiceToken.expires_at": fieldReported, "ServiceToken.status": fieldIrrelevant,

	"AccessConfig.zone_id": fieldReported, "AccessConfig.jwt": fieldReported, "AccessConfig.client_cas": fieldReported,
	"JWTValidator.name": fieldIrrelevant, "JWTValidator.issuer": fieldIrrelevant, "JWTValidator.audiences": fieldIrrelevant,
	"JWTValidator.jwks": fieldReported, "JWTValidator.header": fieldIrrelevant, "JWTValidator.cookie": fieldIrrelevant,

	"devCAData.cert_pem": fieldReported, "devCAData.key_pem": fieldSecret,
	"platformSecretData.secret": fieldSecret,
	// Package secret-rotation (secret.go). secret_since dates the current
	// secret (platform_secret's age); rotation, last_rotation and
	// last_completed hold phases, times and revisions only
	// (platform_secret_rotation).
	"platformSecretData.secret_since": fieldReported, "platformSecretData.next_secret": fieldSecret,
	"platformSecretData.previous_secret": fieldSecret, "platformSecretData.rotation": fieldReported,
	"platformSecretData.last_rotation": fieldReported, "platformSecretData.last_completed": fieldReported,
}

// cryptoElemTypes names the element type of the slice fields above.
var cryptoElemTypes = map[string]string{"Tunnel.keys": "TunnelKey", "AccessConfig.jwt": "JWTValidator"}

// cryptoSystemItems classes the system items (KindSystem) a running
// Service stores.
var cryptoSystemItems = map[string]string{devCAItemID: fieldReported, platformSecretItemID: fieldReported, recompiledItemID: fieldIrrelevant}

// metaFields are model.Meta's fields: never about keys.
var metaFields = []string{"id", "version", "mod_rev", "created_at", "updated_at"}

// jsonFields lists the JSON field names of struct type t (embedded
// structs flattened, model.Meta skipped).
func jsonFields(t reflect.Type) []string {
	var out []string
	for f := range t.Fields() {
		if f.Anonymous && f.Type == reflect.TypeFor[model.Meta]() {
			continue
		}
		if f.Anonymous && f.Type.Kind() == reflect.Struct {
			out = append(out, jsonFields(f.Type)...)
			continue
		}
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name == "-" || !f.IsExported() {
			continue
		}
		if name == "" {
			name = f.Name
		}
		out = append(out, name)
	}
	return out
}

// TestCryptoReportFieldInventory fails when a stored type the report
// covers gains a field nobody classed (a sibling package's new secret, a
// new key type), or a running Service stores a system item nobody classed.
func TestCryptoReportFieldInventory(t *testing.T) {
	types := []reflect.Type{
		reflect.TypeFor[model.Certificate](), reflect.TypeFor[model.Node](), reflect.TypeFor[model.JoinToken](),
		reflect.TypeFor[model.Tunnel](), reflect.TypeFor[model.ServiceToken](), reflect.TypeFor[model.AccessConfig](),
		reflect.TypeFor[model.JWTValidator](), reflect.TypeFor[devCAData](), reflect.TypeFor[platformSecretData](),
	}
	// Element types of slice fields, as they appear (TunnelKey from package
	// tunnel-keys, when present).
	for _, typ := range slices.Clone(types) {
		for f := range typ.Fields() {
			if f.Type.Kind() == reflect.Slice && f.Type.Elem().Kind() == reflect.Struct && f.Type.Elem().PkgPath() == typ.PkgPath() &&
				!slices.Contains(types, f.Type.Elem()) {
				types = append(types, f.Type.Elem())
			}
		}
	}
	for _, typ := range types {
		for _, f := range jsonFields(typ) {
			if _, ok := cryptoFieldClasses[typ.Name()+"."+f]; !ok {
				t.Errorf("classify %s.%s for the crypto report (cryptoreport_secrets_test.go: cryptoFieldClasses)", typ.Name(), f)
			}
		}
	}
	ctx := context.Background()
	e := newEnv(t)
	if _, err := e.svc.EnsureDevCA(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.platformSecret(ctx); err != nil {
		t.Fatal(err)
	}
	e.svc.publish(ctx)
	err := e.store.View(ctx, func(tx store.Tx) error {
		docs, err := tx.List(model.KindSystem, "")
		for _, d := range docs {
			if _, ok := cryptoSystemItems[d.ID]; !ok {
				t.Errorf("classify the system item %q for the crypto report (cryptoreport_secrets_test.go: cryptoSystemItems)", d.ID)
			}
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = metaFields
}

// storedSecrets returns every value of a field classed secret or digest
// in the stored documents of the covered kinds (and of the system items'
// data), keyed by kind/id.field.
func storedSecrets(t *testing.T, st store.Store) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	kinds := map[string]string{
		model.KindCertificate: "Certificate", model.KindNode: "Node", model.KindJoinToken: "JoinToken",
		model.KindTunnel: "Tunnel", model.KindServiceToken: "ServiceToken", model.KindAccessConfig: "AccessConfig",
	}
	var walk func(typ, key string, v any)
	walk = func(typ, key string, v any) {
		switch x := v.(type) {
		case map[string]any:
			for f, fv := range x {
				switch cryptoFieldClasses[typ+"."+f] {
				case fieldSecret, fieldDigest:
					if s, ok := fv.(string); ok && s != "" {
						out[key+"."+f] = []byte(s)
						if raw, err := hex.DecodeString(s); err == nil {
							out[key+"."+f+"(bytes)"] = raw
						}
						if raw, err := base64.StdEncoding.DecodeString(s); err == nil && len(raw) >= 16 {
							out[key+"."+f+"(bytes)"] = raw
						}
					}
				}
				if arr, ok := fv.([]any); ok {
					for _, el := range arr {
						walk(cryptoElemTypes[typ+"."+f], key+"."+f, el)
					}
				}
			}
		}
	}
	err := st.View(context.Background(), func(tx store.Tx) error {
		for kind, typ := range kinds {
			docs, err := tx.List(kind, "")
			if err != nil {
				return err
			}
			for _, d := range docs {
				var m map[string]any
				if err := json.Unmarshal(d.Data, &m); err != nil {
					return err
				}
				walk(typ, kind+"/"+d.ID, m)
			}
		}
		for id, typ := range map[string]string{devCAItemID: "devCAData", platformSecretItemID: "platformSecretData"} {
			d, err := tx.Get(model.KindSystem, id)
			if err != nil {
				continue
			}
			var m struct {
				Data map[string]any `json:"data"`
			}
			if err := json.Unmarshal(d.Data, &m); err != nil {
				return err
			}
			walk(typ, "system/"+id, m.Data)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestCryptoReportHasNoSecrets builds a control plane holding every kind
// of secret, then scans the live and offline reports for each of them
// (and its digest) in raw, hex and base64 forms.
func TestCryptoReportHasNoSecrets(t *testing.T) {
	ctx := context.Background()
	edSeed := bytes.Repeat([]byte{0x42}, ed25519.SeedSize)
	ed := ed25519.NewKeyFromSeed(edSeed)
	mlSeed := bytes.Repeat([]byte{0x24}, mldsa.PrivateKeySize)
	mk, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), mlSeed)
	if err != nil {
		t.Fatal(err)
	}
	ms, err := edgeconfig.NewMLDSA65Signer(mk)
	if err != nil {
		t.Fatal(err)
	}
	acmeKey := crKey(t, elliptic.P256())
	clk := newFakeClock()
	hub := configsync.NewHub(configsync.HubOptions{Logger: quietLogger(), Now: clk.Now})
	ca := newCrCA(t, "Upload CA")
	opts := func(o *Options) {
		o.Hub, o.Now = hub, clk.Now
		o.SigningKeys, o.Signers = []ed25519.PrivateKey{ed}, []edgeconfig.Signer{ms}
		o.Crypto = CryptoFacts{Known: true, SharedEdgeToken: true, AuditLog: "/a/audit.log", DevCA: true,
			Listener: &CryptoListener{Addr: "127.0.0.1:1", Loopback: true, Chain: []*x509.Certificate{ca.cert}, Kex: "prefer"},
			ACME:     &CryptoACME{Directory: "https://user:pass@acme.example/dir?token=QUERYSECRET1234", KeyFile: "/a/acme.key", Public: &acmeKey.PublicKey}}
	}
	e := newEnv(t, opts)
	if _, err := e.svc.EnsureDevCA(ctx); err != nil {
		t.Fatal(err)
	}
	secret, err := e.svc.platformSecret(ctx)
	if err != nil {
		t.Fatal(err)
	}
	z := e.zone(t, "example.com")
	leafKey := crKey(t, elliptic.P384())
	putDocs(t, e.store, model.KindCertificate, ca.issue(t, "ct_1", z.ID, []string{"x.example.com"}, clk.Now().Add(-day), clk.Now().Add(90*day), leafKey))
	joinSecret, _, _, err := e.svc.CreateJoinToken(ctx, "j", time.Hour, 3, model.NodeDefaults{})
	if err != nil {
		t.Fatal(err)
	}
	id, err := e.svc.Enroll(ctx, configsync.EnrollRequest{JoinToken: joinSecret, Name: "edge-a"}, "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	_, tunnelSecret, _, err := e.svc.CreateTunnel(ctx, TunnelRequest{Name: "t1"})
	if err != nil {
		t.Fatal(err)
	}
	_, clientSecret, _, err := e.svc.CreateServiceToken(ctx, z.ID, ServiceTokenRequest{Name: "svc"})
	if err != nil {
		t.Fatal(err)
	}
	acmePEM, _ := certs.EncodeKeyPEM(acmeKey)
	leafPEM, _ := certs.EncodeKeyPEM(leafKey)
	edPKCS8, _ := certs.EncodeKeyPEM(ed)
	secrets := map[string][]byte{
		"platform secret": secret, "join token": []byte(joinSecret), "node token": []byte(id.Token),
		"tunnel secret": []byte(tunnelSecret), "service token secret": []byte(clientSecret),
		"ed25519 seed": edSeed, "ed25519 private key": ed, "ed25519 PKCS#8": edPKCS8, "ML-DSA seed": mlSeed,
		"ACME key": acmePEM, "ACME scalar": acmeKey.D.Bytes(), "leaf key": leafPEM, "leaf scalar": leafKey.D.Bytes(),
		"ACME URL password": []byte("user:pass"), "ACME URL query": []byte("QUERYSECRET1234"),
	}
	for _, s := range []string{joinSecret, id.Token, tunnelSecret, clientSecret} {
		sum := sha256.Sum256([]byte(s))
		secrets["sha256 of "+s[:4]] = sum[:]
	}
	for k, v := range storedSecrets(t, e.store) {
		secrets[k] = v
	}
	for _, want := range []string{"system/devca.key_pem", "system/platform_secret.secret", "certificates/ct_1.key_pem"} {
		if _, ok := secrets[want]; !ok {
			t.Errorf("the stored secrets lack %s: %v", want, mapKeys(secrets))
		}
	}
	live := crReport(t, e.svc, CryptoLive{Fleet: true, AdminTokens: &CryptoAdminTokens{ByRole: map[string]int{"admin": 1}},
		Kex: &CryptoKex{SelfTest: CryptoSelfTest{Ran: true, OK: true}}})
	off, err := OfflineCryptoReport(ctx, e.store, Options{Platform: testPlatform(), SigningKeys: []ed25519.PrivateKey{ed},
		Signers: []edgeconfig.Signer{ms}, Crypto: e.svc.crypto.facts}, CryptoLive{Fleet: true})
	if err != nil {
		t.Fatal(err)
	}
	for name, rep := range map[string]*CryptoReport{"live": live, "offline": off} {
		b, err := json.Marshal(rep)
		if err != nil {
			t.Fatal(err)
		}
		assertNoSecrets(t, name+" report", b, secrets)
		if !bytes.Contains(b, []byte("node_tokens")) || !bytes.Contains(b, []byte("acme.example/dir")) {
			t.Errorf("%s report lacks the items it should show", name)
		}
	}
}

func mapKeys[V any](m map[string]V) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
