package edgeconfig

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha3"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// tunnelTestKeys returns one key pair of each algorithm.
func tunnelTestKeys(t *testing.T) (ed ed25519.PrivateKey, ml *mldsa.PrivateKey) {
	t.Helper()
	ed = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32))
	ml, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return ed, ml
}

func mustTunnelSigner(t *testing.T, priv crypto.PrivateKey) *TunnelAuthSigner {
	t.Helper()
	s, err := NewTunnelAuthSigner(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func mustTunnelKey(t *testing.T, k TrustedKey) TunnelKey {
	t.Helper()
	out, err := NewTunnelKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestTunnelAuthCarrierRoundTrip(t *testing.T) {
	ed, ml := tunnelTestKeys(t)
	keys := []TunnelKey{mustTunnelKey(t, mustTunnelSigner(t, ed).Public()), mustTunnelKey(t, mustTunnelSigner(t, ml).Public())}
	until := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	plain := Tunnel{ID: "tn_a", Name: "office", SecretSHA256: strings.Repeat("ab", 32)}

	for _, a := range []TunnelAuth{{}, {Mode: TunnelAuthSecret}} {
		tn := plain
		if err := tn.SetAuth(a); err != nil || tn != plain {
			t.Fatalf("SetAuth(%+v) = %+v, %v; want the entry unchanged", a, tn, err)
		}
	}
	if a, err := plain.Auth(); err != nil || a.Mode != TunnelAuthSecret || a.Keys != nil || a.PreviousSecretSHA256 != "" {
		t.Fatalf("Auth without an extension = %+v, %v", a, err)
	}

	for _, want := range []TunnelAuth{
		{Mode: TunnelAuthSecret, PreviousSecretSHA256: strings.Repeat("cd", 32), PreviousSecretExpiresAt: until},
		{Mode: TunnelAuthSecretOrKey, Keys: keys, PreviousSecretSHA256: strings.Repeat("cd", 32), PreviousSecretExpiresAt: until},
		{Mode: TunnelAuthKey, Keys: keys},
		{Mode: TunnelAuthKey},
	} {
		tn := plain
		tn.Name += "\nlater-extension/3 {}" // kept, and no reader is disturbed by it
		if err := tn.SetAuth(want); err != nil {
			t.Fatal(err)
		}
		got, err := tn.Auth()
		if err != nil || got.Mode != want.Mode || len(got.Keys) != len(want.Keys) || got.PreviousSecretSHA256 != want.PreviousSecretSHA256 ||
			!got.PreviousSecretExpiresAt.Equal(want.PreviousSecretExpiresAt) {
			t.Fatalf("round trip = %+v, %v; want %+v", got, err, want)
		}
		for i, k := range got.Keys {
			if pub, err := k.Parse(); err != nil || pub.Alg != k.Alg {
				t.Fatalf("key %d: %+v, %v", i, pub, err)
			}
		}
		if tn.DisplayName() != "office" || !strings.HasPrefix(tn.Name, "office\nlater-extension/3 {}\ntunnel-auth/1 {") {
			t.Fatalf("name %q, display name %q", tn.Name, tn.DisplayName())
		}
		if err := tn.SetAuth(TunnelAuth{}); err != nil || tn.Name != "office\nlater-extension/3 {}" {
			t.Fatalf("removing the extension left %q, %v", tn.Name, err)
		}
	}
}

// oldTunnel80e is edgeconfig.Tunnel as edges built at 80e418e decode it,
// frozen. Such an edge recomputes a config's digest from it.
type oldTunnel80e struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	SecretSHA256 string `json:"secret_sha256"`
}

// An edge built at 80e418e re-encodes what it decoded to check the digest,
// so every tunnel entry must survive that byte for byte. A new JSON field
// on Tunnel fails this test: it would make such an edge reject the whole
// config.
func TestTunnelEntriesSurviveOldEdges(t *testing.T) {
	ed, ml := tunnelTestKeys(t)
	keys := []TunnelKey{mustTunnelKey(t, mustTunnelSigner(t, ed).Public()), mustTunnelKey(t, mustTunnelSigner(t, ml).Public())}
	prev, until := strings.Repeat("cd", 32), time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	tunnels := []Tunnel{
		{ID: "tn_a", Name: "a", SecretSHA256: strings.Repeat("ab", 32)},
		{ID: "tn_b", Name: "b", SecretSHA256: strings.Repeat("ab", 32)},
		{ID: "tn_c", Name: "c", SecretSHA256: strings.Repeat("ab", 32)},
		{ID: "tn_d", Name: "d", SecretSHA256: NoTunnelSecret},
	}
	for i, a := range []TunnelAuth{
		{}, {PreviousSecretSHA256: prev, PreviousSecretExpiresAt: until},
		{Mode: TunnelAuthSecretOrKey, PreviousSecretSHA256: prev, PreviousSecretExpiresAt: until, Keys: keys}, {Mode: TunnelAuthKey, Keys: keys},
	} {
		if err := tunnels[i].SetAuth(a); err != nil {
			t.Fatal(err)
		}
	}
	sent, err := json.Marshal(tunnels)
	if err != nil {
		t.Fatal(err)
	}
	var old []oldTunnel80e
	if err := json.Unmarshal(sent, &old); err != nil {
		t.Fatal(err)
	}
	again, err := json.Marshal(old)
	if err != nil || !bytes.Equal(sent, again) {
		t.Fatalf("an 80e418e edge computes another digest: it re-encodes\n%s\nas\n%s (%v)", sent, again, err)
	}
	for _, o := range old {
		if len(o.SecretSHA256) != 64 { // it ignores such a tunnel with a warning
			t.Errorf("tunnel %s: secret_sha256 %q is not a SHA-256", o.ID, o.SecretSHA256)
		}
	}
}

func TestTunnelAuthExtRejected(t *testing.T) {
	for _, tc := range []struct {
		name, ext string
		want      error
	}{
		{"next major", `tunnel-auth/2 {"mode":"key"}`, ErrTunnelAuthVersion},
		{"no major", `tunnel-auth {"mode":"key"}`, ErrTunnelAuthVersion},
		{"bad major", `tunnel-auth/1x {"mode":"key"}`, ErrTunnelAuthVersion},
		{"no body", `tunnel-auth/1`, ErrTunnelAuthSyntax},
		{"not json", `tunnel-auth/1 mode=key`, ErrTunnelAuthSyntax},
		{"bad time", `tunnel-auth/1 {"previous_secret_expires_at":"tomorrow"}`, ErrTunnelAuthSyntax},
		{"unknown mode", `tunnel-auth/1 {"mode":"anything"}`, ErrTunnelAuthMode},
		{"twice", `tunnel-auth/1 {"mode":"key"}` + "\n" + `tunnel-auth/1 {"mode":"secret"}`, ErrTunnelAuthSyntax},
		{"too long", `tunnel-auth/1 {"x":"` + strings.Repeat("x", maxTunnelAuthExt) + `"}`, ErrTunnelAuthTooLong},
		{"too many keys", `tunnel-auth/1 {"mode":"key","keys":[` + strings.TrimSuffix(strings.Repeat(`{},`, MaxTunnelKeys+1), ",") + `]}`, ErrTunnelAuthKeys},
	} {
		tn := Tunnel{ID: "tn_a", Name: "office\n" + tc.ext, SecretSHA256: strings.Repeat("ab", 32)}
		if a, err := tn.Auth(); !errors.Is(err, tc.want) || a.Mode != "" {
			t.Errorf("%s: Auth = %+v, %v; want %v", tc.name, a, err, tc.want)
		}
	}
	// Members added later under the same major are ignored.
	tn := Tunnel{Name: "office\n" + `tunnel-auth/1 {"mode":"key","later":{"a":1}}`}
	if a, err := tn.Auth(); err != nil || a.Mode != TunnelAuthKey {
		t.Errorf("unknown member: %+v, %v", a, err)
	}
	for name, a := range map[string]TunnelAuth{
		"unknown mode": {Mode: "x"}, "too many keys": {Mode: TunnelAuthKey, Keys: make([]TunnelKey, MaxTunnelKeys+1)},
	} {
		tn := Tunnel{Name: "office"}
		if err := tn.SetAuth(a); err == nil || tn.Name != "office" {
			t.Errorf("SetAuth, %s: %v, name %q", name, err, tn.Name)
		}
	}
}

// A connector's signature never passes for a config signature and a config
// signature never opens a tunnel, even when one key serves both by mistake.
func TestTunnelAuthSignatureSeparation(t *testing.T) {
	ed, ml := tunnelTestKeys(t)
	edSigner, err := NewEd25519Signer(ed)
	if err != nil {
		t.Fatal(err)
	}
	mlSigner, err := NewMLDSA65Signer(ml)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &Config{Schema: SchemaVersion, Epoch: "e", Rev: 1}
	cfg.Digest = ComputeDigest(cfg)
	configMsg := SigningMessage(cfg)
	for _, tc := range []struct {
		tunnel *TunnelAuthSigner
		config Signer
	}{{mustTunnelSigner(t, ed), edSigner}, {mustTunnelSigner(t, ml), mlSigner}} {
		alg, pub := tc.tunnel.Alg(), tc.tunnel.Public()
		if tc.tunnel.KeyID() != tc.config.KeyID() {
			t.Fatalf("%s: key ids %s and %s", alg, tc.tunnel.KeyID(), tc.config.KeyID())
		}
		msg := []byte("platform-tunnel-auth-v2\x00" + strings.Repeat("k", 32))
		sig, err := tc.tunnel.SignTunnelAuth(msg)
		if err != nil || !VerifyTunnelAuth(pub, msg, sig) {
			t.Fatalf("%s: signature does not verify (%v)", alg, err)
		}
		for name, bad := range map[string][]byte{"nil": nil, "empty": {}, "truncated": sig[:len(sig)-1], "longer": append(bytes.Clone(sig), 0), "flipped": flipLast(sig)} {
			if VerifyTunnelAuth(pub, msg, bad) {
				t.Errorf("%s: %s signature verifies", alg, name)
			}
		}
		if VerifyTunnelAuth(pub, append(bytes.Clone(msg), 'x'), sig) || VerifyTunnelAuth(TrustedKey{Alg: "none", Pub: pub.Pub}, msg, sig) ||
			VerifyTunnelAuth(TrustedKey{Alg: alg}, msg, sig) || VerifyTunnelAuth(TrustedKey{}, msg, sig) {
			t.Errorf("%s: another message, algorithm or key verifies", alg)
		}
		// The real config message, signed as a config: no tunnel opens with it
		// (the edge verifies its own message, which has another prefix)...
		csig, err := tc.config.Sign(configMsg)
		if err != nil {
			t.Fatal(err)
		}
		if VerifyTunnelAuth(pub, msg, csig) {
			t.Errorf("%s: a config signature opens a tunnel", alg)
		}
		// ... and a tunnel signature on a config is not a valid one.
		tsig := cfg.withSignature(tc.tunnel.KeyID(), alg, sig)
		keys := Keys{}
		if _, err := keys.Add(alg, pub.Pub); err != nil {
			t.Fatal(err)
		}
		if err := Verify(tsig, keys); err == nil {
			t.Errorf("%s: a tunnel signature passes for a config signature", alg)
		}
		if bytes.HasPrefix(configMsg, []byte("platform-tunnel-auth")) {
			t.Error("config and tunnel messages share a prefix")
		}
	}
	// ML-DSA: apart even over the same message bytes.
	msg := []byte("same bytes")
	pub := mustTunnelSigner(t, ml).Public()
	csig, _ := mlSigner.Sign(msg)
	tsig, _ := mustTunnelSigner(t, ml).SignTunnelAuth(msg)
	if VerifyTunnelAuth(pub, msg, csig) || mldsa65Verify(pub.Pub, msg, tsig) {
		t.Error("ML-DSA signatures of the two uses are interchangeable")
	}
}

func flipLast(sig []byte) []byte {
	b := bytes.Clone(sig)
	b[len(b)-1] ^= 1
	return b
}

// withSignature returns a copy of c carrying only that signature.
func (c *Config) withSignature(id, alg string, sig []byte) *Config {
	cp := *c
	cp.Signatures = []Signature{{KeyID: id, Alg: alg, Sig: base64.StdEncoding.EncodeToString(sig)}}
	return &cp
}

func pemOf(t *testing.T, typ string, der []byte, err error) []byte {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
}

func TestParseTunnelKeyPEM(t *testing.T) {
	ed, ml := tunnelTestKeys(t)
	spki := func(pub any) []byte {
		der, err := x509.MarshalPKIXPublicKey(pub)
		return pemOf(t, "PUBLIC KEY", der, err)
	}
	for alg, pub := range map[string]any{AlgEd25519: ed.Public(), AlgMLDSA65: ml.PublicKey()} {
		k, err := ParseTunnelKeyPEM(spki(pub))
		if err != nil || k.Alg != alg {
			t.Fatalf("%s: %+v, %v", alg, k, err)
		}
		again, err := EncodeTunnelKeyPEM(k)
		if err != nil || !bytes.Equal(again, spki(pub)) {
			t.Fatalf("%s: re-encoded %q, %v", alg, again, err)
		}
	}
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ml44, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(ed)
	priv := pemOf(t, "PRIVATE KEY", privDER, err)
	edPEM := spki(ed.Public())
	for name, tc := range map[string]struct {
		in   []byte
		want string
	}{
		"empty":              {nil, "no PEM"},
		"not pem":            {[]byte("MCowBQYDK2VwAyEA"), "no PEM"},
		"private key":        {priv, "this is a private key"},
		"public and private": {append(bytes.Clone(edPEM), priv...), "this is a private key"},
		"certificate":        {pemOf(t, "CERTIFICATE", []byte{1}, nil), `unexpected PEM block "CERTIFICATE"`},
		"two keys":           {append(bytes.Clone(edPEM), edPEM...), "more than one PEM block"},
		"garbage der":        {pemOf(t, "PUBLIC KEY", []byte{1, 2, 3}, nil), "malformed"},
		"trailing der":       {pemOf(t, "PUBLIC KEY", append(mustDER(t, edPEM), 0), nil), "trailing"},
		"rsa":                {spki(rk.Public()), "rsa.PublicKey"},
		"ecdsa":              {spki(ec.Public()), "ecdsa.PublicKey"},
		"ml-dsa-44":          {spki(ml44.PublicKey()), "ML-DSA-44"},
		"oversized":          {pemOf(t, "PUBLIC KEY", make([]byte, maxTunnelKeyDER+1), nil), "too long"},
	} {
		_, err := ParseTunnelKeyPEM(tc.in)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
			continue
		}
		if bytes.Contains([]byte(err.Error()), []byte("MC4CAQ")) {
			t.Errorf("%s: the error shows key material: %v", name, err)
		}
	}
}

func mustDER(t *testing.T, p []byte) []byte {
	t.Helper()
	b, _ := pem.Decode(p)
	if b == nil {
		t.Fatal("no PEM block")
	}
	return b.Bytes
}

func TestTunnelKeyParseRejects(t *testing.T) {
	ed, ml := tunnelTestKeys(t)
	good, other := mustTunnelKey(t, mustTunnelSigner(t, ed).Public()), mustTunnelKey(t, mustTunnelSigner(t, ml).Public())
	for name, k := range map[string]TunnelKey{
		"empty":             {},
		"no id":             {Alg: good.Alg, SPKI: good.SPKI},
		"another key's id":  {ID: other.ID, Alg: good.Alg, SPKI: good.SPKI},
		"another algorithm": {ID: good.ID, Alg: AlgMLDSA65, SPKI: good.SPKI},
		"unknown algorithm": {ID: good.ID, Alg: "none", SPKI: good.SPKI},
		"no key":            {ID: good.ID, Alg: good.Alg},
		"not base64":        {ID: good.ID, Alg: good.Alg, SPKI: "%%"},
		"oversized":         {ID: good.ID, Alg: good.Alg, SPKI: strings.Repeat("A", 8<<10)},
	} {
		if _, err := k.Parse(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if k, err := good.Parse(); err != nil || !k.Equal(mustTunnelSigner(t, ed).Public()) {
		t.Fatalf("good key: %v", err)
	}
}

// TestOpenTunnelKeysRefused: anyone can sign for an ed25519 key of small
// order and for an ML-DSA key with t1 = 0, as this test does without a
// private key. Such a key can be neither registered nor used by an edge.
func TestOpenTunnelKeysRefused(t *testing.T) {
	// With S = 0 and R the encoding of the point 0, verification checks
	// that k*A is 0: true for every k that A's order (at most 8) divides.
	var forged [64]byte
	forged[0] = 1
	for i, y := range smallOrderY {
		for _, sign := range []byte{0, 0x80} {
			pub := bytes.Clone(y[:])
			pub[31] |= sign
			k := TrustedKey{Alg: AlgEd25519, Pub: ed25519.PublicKey(pub)}
			opened := false
			for n := range 400 {
				opened = opened || VerifyTunnelAuth(k, fmt.Appendf(nil, "message %d", n), forged[:])
			}
			decodes := opened || sign == 0 // x = 0 has no negative: that encoding may not decode
			if !decodes {
				continue
			}
			if !opened {
				t.Errorf("smallOrderY[%d] is not of small order", i)
			}
			if err := checkTunnelKey(k); !errors.Is(err, errOpenTunnelKey) {
				t.Errorf("smallOrderY[%d], sign %#x: %v", i, sign, err)
			}
			if _, err := NewTunnelKey(k); err == nil {
				t.Errorf("smallOrderY[%d]: published", i)
			}
			der, err := x509.MarshalPKIXPublicKey(ed25519.PublicKey(pub))
			if _, perr := ParseTunnelKeyPEM(pemOf(t, "PUBLIC KEY", der, err)); !errors.Is(perr, errOpenTunnelKey) {
				t.Errorf("smallOrderY[%d]: registered (%v)", i, perr)
			}
			id, _ := KeyIDFor(AlgEd25519, k.Pub)
			if _, perr := (TunnelKey{ID: id, Alg: AlgEd25519, SPKI: base64.StdEncoding.EncodeToString(der)}).Parse(); !errors.Is(perr, errOpenTunnelKey) {
				t.Errorf("smallOrderY[%d]: an edge uses it (%v)", i, perr)
			}
		}
	}

	// ML-DSA-65: z = 0 and no hints verify when t1 = 0, with
	// c~ = H(mu || w1Encode(0), 48).
	raw := make([]byte, mldsa.MLDSA65PublicKeySize)
	raw[0] = 1 // any rho
	pub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), raw)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("message")
	shake := func(n int, parts ...[]byte) []byte {
		h := sha3.NewSHAKE256()
		for _, p := range parts {
			_, _ = h.Write(p)
		}
		out := make([]byte, n)
		_, _ = h.Read(out)
		return out
	}
	mu := shake(64, shake(64, raw), []byte{0, byte(len(TunnelAuthContext))}, []byte(TunnelAuthContext), msg)
	sig := shake(48, mu, make([]byte, 768))
	for range 5 * 256 / 2 { // z = 0: gamma1 - 0 = 2^19 in 20 bits, two per 5 bytes
		sig = append(sig, 0, 0, 0x08, 0, 0x80)
	}
	sig = append(sig, make([]byte, 55+6)...)
	k := TrustedKey{Alg: AlgMLDSA65, Pub: pub}
	if !VerifyTunnelAuth(k, msg, sig) {
		t.Fatalf("the forged signature (%d bytes) does not verify: the premise of checkTunnelKey is wrong", len(sig))
	}
	if err := checkTunnelKey(k); !errors.Is(err, errOpenTunnelKey) {
		t.Errorf("ML-DSA key with t1 = 0: %v", err)
	}
}

func TestNewTunnelAuthSigner(t *testing.T) {
	ed, ml := tunnelTestKeys(t)
	for _, priv := range []crypto.PrivateKey{ed, ml} {
		s := mustTunnelSigner(t, priv)
		if id, err := KeyIDFor(s.Alg(), s.Public().Pub); err != nil || id != s.KeyID() {
			t.Errorf("%s: key id %s, want %s (%v)", s.Alg(), s.KeyID(), id, err)
		}
		for _, out := range []string{fmt.Sprint(s), fmt.Sprintf("%+v", s), fmt.Sprintf("%#v", s)} {
			if out != s.Alg()+" tunnel key "+s.KeyID() {
				t.Errorf("printed as %q", out)
			}
		}
		if _, isConfigSigner := any(s).(Signer); isConfigSigner {
			t.Error("a connector key can sign configs")
		}
	}
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ml87, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		priv crypto.PrivateKey
		want string
	}{
		"nil":             {nil, "cannot authenticate a connector"},
		"ecdsa":           {ec, "ecdsa.PrivateKey"},
		"short ed25519":   {ed[:10], "invalid ed25519"},
		"nil ml-dsa":      {(*mldsa.PrivateKey)(nil), "nil ML-DSA"},
		"zero ml-dsa":     {&mldsa.PrivateKey{}, "invalid ML-DSA"},
		"ml-dsa-87":       {ml87, "ML-DSA-87"},
		"a public key":    {ed.Public(), "ed25519.PublicKey"},
		"a config signer": {func() any { s, _ := NewEd25519Signer(ed); return s }(), "cannot authenticate a connector"},
	} {
		if s, err := NewTunnelAuthSigner(tc.priv); err == nil || s != nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, %v; want %q", name, s, err, tc.want)
		}
	}
}

func BenchmarkVerifyTunnelAuth(b *testing.B) {
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	ml, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		b.Fatal(err)
	}
	for _, priv := range []crypto.PrivateKey{ed, ml} {
		s, err := NewTunnelAuthSigner(priv)
		if err != nil {
			b.Fatal(err)
		}
		msg := make([]byte, 56)
		sig, err := s.SignTunnelAuth(msg)
		if err != nil {
			b.Fatal(err)
		}
		b.Run("verify/"+s.Alg(), func(b *testing.B) {
			for b.Loop() {
				if !VerifyTunnelAuth(s.Public(), msg, sig) {
					b.Fatal("invalid")
				}
			}
		})
		b.Run("sign/"+s.Alg(), func(b *testing.B) {
			for b.Loop() {
				if _, err := s.SignTunnelAuth(msg); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
