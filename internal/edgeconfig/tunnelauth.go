package edgeconfig

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Tunnel authentication.
//
// A tunnel's connectors authenticate with the tunnel's secret (auth mode
// "secret", the only one edges built before key authentication know), with
// one of the tunnel's registered keys ("key"), or with either
// ("secret_or_key"). After a rotation the previous secret may stay valid
// until an absolute time.
//
// Those edges recompute a config's digest from the fields they know and
// reject the whole config when a new field carries a value, so the mode,
// the previous secret's digest and the public keys travel in Tunnel.Name,
// which every edge decodes and none interprets, as the extension line
//
//	"tunnel-auth/1 " + JSON (TunnelAuth)
//
// (ParseExtLines). A tunnel in mode "secret" without a previous secret has
// no extension: its entry is what it was before. In mode "key"
// Tunnel.SecretSHA256 is NoTunnelSecret, a valid digest nobody can produce
// a secret for: an older edge keeps the tunnel and refuses every connector
// of it, where an empty digest would fail the control plane's own
// validation after a rollback and stop it from publishing.
//
// The extension restricts who may attach, so an edge that cannot read it
// (unknown major version, malformed body, unknown mode) must refuse the
// tunnel, never fall back to SecretSHA256 (Tunnel.Auth returns an error).

// Tunnel authentication modes (TunnelAuth.Mode).
const (
	TunnelAuthSecret      = "secret"
	TunnelAuthSecretOrKey = "secret_or_key"
	TunnelAuthKey         = "key"
)

const (
	// MaxTunnelKeys bounds the public keys of one tunnel.
	MaxTunnelKeys = 8

	// NoTunnelSecret is the SecretSHA256 of a tunnel in mode "key": the
	// digest of no secret anybody can present.
	NoTunnelSecret = "0000000000000000000000000000000000000000000000000000000000000000"

	// TunnelAuthContext is the FIPS 204 context string of the ML-DSA-65
	// signatures connectors authenticate with. It differs from
	// MLDSA65Context, so a tunnel authentication signature never verifies
	// as a config signature, nor the reverse, even with one key. (Ed25519
	// signatures are kept apart by the prefixes of the signed messages:
	// see package tunnel and SigningMessage.) Fixed: changing it breaks
	// every connector with an ML-DSA key.
	TunnelAuthContext = "platform-tunnel-auth-v2"

	// TunnelAuthExt is the name of the extension line.
	TunnelAuthExt   = "tunnel-auth"
	tunnelAuthMajor = 1
	// maxTunnelAuthExt bounds the extension body, in bytes: 8 ML-DSA-65
	// keys take about 21 KiB.
	maxTunnelAuthExt = 64 << 10
	// maxTunnelKeyDER bounds a key's DER encoding (ML-DSA-65: 1974 bytes).
	maxTunnelKeyDER = 4 << 10
)

// Errors of Tunnel.Auth. They are fixed texts that never include the
// value, which holds a digest of a credential.
var (
	ErrTunnelAuthVersion = errors.New("edgeconfig: tunnel-auth extension: unsupported version")
	ErrTunnelAuthSyntax  = errors.New("edgeconfig: tunnel-auth extension: malformed")
	ErrTunnelAuthTooLong = errors.New("edgeconfig: tunnel-auth extension: too long")
	ErrTunnelAuthMode    = errors.New("edgeconfig: tunnel-auth extension: unknown mode")
	ErrTunnelAuthKeys    = errors.New("edgeconfig: tunnel-auth extension: too many keys")
)

// TunnelAuth says how a tunnel's connectors authenticate, besides
// Tunnel.SecretSHA256. JSON members this build does not know are ignored:
// a member added under the same major version must be safe to ignore, a
// restricting change needs a new major.
type TunnelAuth struct {
	// Mode is one of the TunnelAuth* modes; "" (in JSON) is "secret".
	Mode string `json:"mode,omitempty"`
	// PreviousSecretSHA256 is the hex SHA-256 of the secret the last
	// rotation replaced, accepted until PreviousSecretExpiresAt (UTC).
	// Never in mode "key".
	PreviousSecretSHA256    string    `json:"previous_secret_sha256,omitempty"`
	PreviousSecretExpiresAt time.Time `json:"previous_secret_expires_at,omitzero"`
	// Keys are the registered public keys, sorted by ID. Only in modes
	// "secret_or_key" and "key".
	Keys []TunnelKey `json:"keys,omitempty"`
}

// TunnelKey is one registered public key.
type TunnelKey struct {
	ID   string `json:"id"`   // KeyIDFor(Alg, key)
	Alg  string `json:"alg"`  // AlgEd25519 or AlgMLDSA65
	SPKI string `json:"spki"` // base64 of the DER SubjectPublicKeyInfo
}

// DisplayName returns the tunnel's name without extension lines. Use it
// wherever the name is shown: the extension holds a digest of a credential.
func (t Tunnel) DisplayName() string {
	name, _ := ParseExtLines(t.Name)
	return name
}

// Auth returns how t's connectors authenticate, with Mode never empty: mode
// "secret" and nothing else without a tunnel-auth extension. On an error
// the tunnel must accept no connector.
func (t Tunnel) Auth() (TunnelAuth, error) {
	_, exts := ParseExtLines(t.Name)
	var found *Ext
	for i := range exts {
		if exts[i].Name != TunnelAuthExt {
			continue
		}
		if found != nil {
			return TunnelAuth{}, ErrTunnelAuthSyntax // twice: ambiguous
		}
		found = &exts[i]
	}
	if found == nil {
		return TunnelAuth{Mode: TunnelAuthSecret}, nil
	}
	if found.Major != tunnelAuthMajor {
		return TunnelAuth{}, ErrTunnelAuthVersion
	}
	if len(found.Body) > maxTunnelAuthExt {
		return TunnelAuth{}, ErrTunnelAuthTooLong
	}
	var a TunnelAuth
	if err := json.Unmarshal([]byte(found.Body), &a); err != nil {
		return TunnelAuth{}, ErrTunnelAuthSyntax
	}
	if a.Mode == "" {
		a.Mode = TunnelAuthSecret
	}
	if err := a.check(); err != nil {
		return TunnelAuth{}, err
	}
	return a, nil
}

func (a *TunnelAuth) check() error {
	switch a.Mode {
	case TunnelAuthSecret, TunnelAuthSecretOrKey, TunnelAuthKey:
	default:
		return ErrTunnelAuthMode
	}
	if len(a.Keys) > MaxTunnelKeys {
		return ErrTunnelAuthKeys
	}
	return nil
}

// SetAuth replaces t's tunnel-auth extension with a. Mode "secret" (or "")
// without a previous secret and keys removes it, leaving Name byte for byte
// as it was before any extension was set. Other extension lines are kept.
// On an error t is unchanged.
func (t *Tunnel) SetAuth(a TunnelAuth) error {
	if a.Mode == "" {
		a.Mode = TunnelAuthSecret
	}
	if err := a.check(); err != nil {
		return err
	}
	name, exts := ParseExtLines(t.Name)
	kept := exts[:0:0]
	for _, e := range exts {
		if e.Name != TunnelAuthExt {
			kept = append(kept, e)
		}
	}
	if a.Mode != TunnelAuthSecret || a.PreviousSecretSHA256 != "" || len(a.Keys) > 0 {
		raw, err := json.Marshal(a)
		if err != nil {
			return ErrTunnelAuthSyntax
		}
		if len(raw) > maxTunnelAuthExt {
			return ErrTunnelAuthTooLong
		}
		kept = append(kept, Ext{Name: TunnelAuthExt, Major: tunnelAuthMajor, Body: string(raw)})
	}
	t.Name = formatExtLines(name, kept)
	return nil
}

// ---- keys -------------------------------------------------------------------

// NewTunnelKey returns the config entry of public key k.
func NewTunnelKey(k TrustedKey) (TunnelKey, error) {
	id, err := KeyIDFor(k.Alg, k.Pub)
	if err != nil {
		return TunnelKey{}, err
	}
	if err := checkTunnelKey(k); err != nil {
		return TunnelKey{}, err
	}
	der, err := x509.MarshalPKIXPublicKey(k.Pub)
	if err != nil {
		return TunnelKey{}, fmt.Errorf("edgeconfig: tunnel key %s: %v", id, err)
	}
	return TunnelKey{ID: id, Alg: k.Alg, SPKI: base64.StdEncoding.EncodeToString(der)}, nil
}

// Parse decodes k: a key of the registered algorithm it names, with the key
// id it names. An edge ignores (and logs) a key that does not parse.
func (k TunnelKey) Parse() (TrustedKey, error) {
	if len(k.SPKI) > base64.StdEncoding.EncodedLen(maxTunnelKeyDER) {
		return TrustedKey{}, errors.New("edgeconfig: tunnel key: too long")
	}
	der, err := base64.StdEncoding.Strict().DecodeString(k.SPKI)
	if err != nil {
		return TrustedKey{}, errors.New("edgeconfig: tunnel key: spki is not base64")
	}
	pub, err := parseTunnelSPKI(der)
	if err != nil {
		return TrustedKey{}, err
	}
	if pub.Alg != k.Alg {
		return TrustedKey{}, fmt.Errorf("edgeconfig: tunnel key: an %s key named %q", pub.Alg, clipReported(k.Alg))
	}
	id, err := KeyIDFor(pub.Alg, pub.Pub)
	if err != nil {
		return TrustedKey{}, err
	}
	if id != k.ID {
		return TrustedKey{}, fmt.Errorf("edgeconfig: tunnel key: key %s named %q", id, clipReported(k.ID))
	}
	return pub, nil
}

// parseTunnelSPKI parses a DER SubjectPublicKeyInfo of a registered
// signature algorithm. A key of another algorithm is an error naming its
// type.
func parseTunnelSPKI(der []byte) (TrustedKey, error) {
	if len(der) > maxTunnelKeyDER {
		return TrustedKey{}, errors.New("edgeconfig: tunnel key: too long")
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return TrustedKey{}, fmt.Errorf("edgeconfig: tunnel key: malformed or of an unsupported algorithm: %v", err)
	}
	alg, ok := AlgorithmOf(pub)
	if !ok {
		return TrustedKey{}, fmt.Errorf("edgeconfig: tunnel key: unsupported key algorithm %s (want %s or %s)", publicKeyKind(pub), AlgEd25519, AlgMLDSA65)
	}
	k := TrustedKey{Alg: alg, Pub: pub}
	return k, checkTunnelKey(k)
}

// publicKeyKind names the type of a key of no registered algorithm.
func publicKeyKind(pub crypto.PublicKey) string {
	if ml, ok := pub.(*mldsa.PublicKey); ok && ml != nil {
		switch len(ml.Bytes()) { // Parameters panics on a zero key
		case mldsa.MLDSA44PublicKeySize, mldsa.MLDSA87PublicKeySize:
			return ml.Parameters().String()
		}
	}
	return strings.TrimPrefix(fmt.Sprintf("%T", pub), "*") // rsa.PublicKey, ecdsa.PublicKey, ...
}

// ParseTunnelKeyPEM parses the public key of a connector: one PEM "PUBLIC
// KEY" block (PKIX) of a registered signature algorithm, as platform keygen
// writes to its .pub file. A private key is refused.
func ParseTunnelKeyPEM(b []byte) (TrustedKey, error) {
	block, rest := pem.Decode(b)
	switch {
	case block == nil:
		return TrustedKey{}, errors.New(`edgeconfig: tunnel key: no PEM "PUBLIC KEY" block found`)
	case strings.Contains(block.Type, "PRIVATE"), bytes.Contains(rest, []byte("PRIVATE KEY-----")):
		return TrustedKey{}, errors.New("edgeconfig: tunnel key: this is a private key, which must never leave the connector's host: " +
			"replace the key pair and register the new public key (the .pub file platform keygen writes)")
	case block.Type != "PUBLIC KEY":
		return TrustedKey{}, fmt.Errorf(`edgeconfig: tunnel key: unexpected PEM block %q (want "PUBLIC KEY")`, clipReported(block.Type))
	case len(bytes.TrimSpace(rest)) > 0:
		return TrustedKey{}, errors.New("edgeconfig: tunnel key: more than one PEM block (register one key at a time)")
	}
	return parseTunnelSPKI(block.Bytes)
}

// EncodeTunnelKeyPEM is the inverse of ParseTunnelKeyPEM.
func EncodeTunnelKeyPEM(k TrustedKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(k.Pub)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}

// errOpenTunnelKey refuses a key whose signatures anyone can make.
var errOpenTunnelKey = errors.New("edgeconfig: tunnel key: anyone can sign for this public key (a placeholder or corrupted key): generate one with platform keygen")

// checkTunnelKey refuses the public keys that no private key belongs to and
// for which anyone can make valid signatures: an ed25519 key of small order
// (the all-zero placeholder is one) and an ML-DSA key whose t1 is zero.
// Registering one would open the tunnel to whoever knows its key id.
func checkTunnelKey(k TrustedKey) error {
	a, ok := algorithms[k.Alg]
	if !ok {
		return fmt.Errorf("edgeconfig: unsupported signature algorithm %q", clipReported(k.Alg))
	}
	raw, ok := a.keyBytes(k.Pub)
	if !ok {
		return fmt.Errorf("edgeconfig: a %T is not a valid %s public key", k.Pub, k.Alg)
	}
	switch k.Alg {
	case AlgEd25519:
		y := [ed25519.PublicKeySize]byte(raw)
		y[31] &= 0x7f // without the sign of x
		for i := range smallOrderY {
			if y == smallOrderY[i] {
				return errOpenTunnelKey
			}
		}
	case AlgMLDSA65:
		if zero := make([]byte, len(raw)-32); bytes.Equal(raw[32:], zero) {
			return errOpenTunnelKey // rho || t1
		}
	}
	return nil
}

// smallOrderY are the encodings (sign bit cleared) of the y coordinates of
// edwards25519's eight small-order points, the two that have a second,
// non-canonical encoding included. TestOpenTunnelKeysRefused proves each is
// one.
var smallOrderY = [7][32]byte{
	{}, // 0: order 4
	{0: 1},
	{0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0,
		0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x05}, // order 8
	{0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f,
		0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a}, // order 8
	fieldPrimePlus(-1), // order 2
	fieldPrimePlus(0),  // 0 again
	fieldPrimePlus(1),  // 1 again
}

// fieldPrimePlus returns the little-endian encoding of 2^255-19+d.
func fieldPrimePlus(d int) (y [32]byte) {
	for i := range y {
		y[i] = 0xff
	}
	y[0], y[31] = byte(0xed+d), 0x7f
	return y
}

// ---- signatures ---------------------------------------------------------------

// TunnelAuthSigner signs tunnel authentication messages with one connector
// key (connector.Options.Key). It is not a Signer: a config signing key
// cannot be passed where a connector key belongs, nor the reverse.
type TunnelAuthSigner struct {
	alg  string
	id   string
	pub  crypto.PublicKey
	sign func(msg []byte) ([]byte, error)
}

// NewTunnelAuthSigner returns the signer of a connector's private key: an
// ed25519.PrivateKey or an ML-DSA-65 *mldsa.PrivateKey, as
// x509.ParsePKCS8PrivateKey returns them. Any other key is an error naming
// its type. Errors never show key material.
func NewTunnelAuthSigner(priv crypto.PrivateKey) (*TunnelAuthSigner, error) {
	switch k := priv.(type) {
	case ed25519.PrivateKey:
		s, err := NewEd25519Signer(k) // checks the key
		if err != nil {
			return nil, err
		}
		return &TunnelAuthSigner{alg: s.Alg(), id: s.KeyID(), pub: s.Public(), sign: s.Sign}, nil
	case *mldsa.PrivateKey:
		if k != nil {
			switch pub := k.PublicKey(); len(pub.Bytes()) {
			case mldsa.MLDSA44PublicKeySize, mldsa.MLDSA87PublicKeySize:
				return nil, fmt.Errorf("edgeconfig: an %s key cannot authenticate a connector: use an ML-DSA-65 key (%s)", pub.Parameters(), AlgMLDSA65)
			}
		}
		s, err := NewMLDSA65Signer(k) // checks the key, nil and zero ones included
		if err != nil {
			return nil, err
		}
		return &TunnelAuthSigner{alg: s.Alg(), id: s.KeyID(), pub: s.Public(), sign: func(msg []byte) ([]byte, error) {
			return k.Sign(nil, msg, &mldsa.Options{Context: TunnelAuthContext})
		}}, nil
	}
	return nil, fmt.Errorf("edgeconfig: a %s cannot authenticate a connector: use an %s or ML-DSA-65 key", strings.TrimPrefix(fmt.Sprintf("%T", priv), "*"), AlgEd25519)
}

// Alg returns AlgEd25519 or AlgMLDSA65.
func (s *TunnelAuthSigner) Alg() string { return s.alg }

// KeyID returns the key id the control plane registers the key under.
func (s *TunnelAuthSigner) KeyID() string { return s.id }

// Public returns the public key to register.
func (s *TunnelAuthSigner) Public() TrustedKey { return TrustedKey{Alg: s.alg, Pub: s.pub} }

// SignTunnelAuth signs a tunnel authentication message (package tunnel).
func (s *TunnelAuthSigner) SignTunnelAuth(msg []byte) ([]byte, error) { return s.sign(msg) }

// String and GoString keep the private key out of %v, %+v and %#v.
func (s *TunnelAuthSigner) String() string   { return s.alg + " tunnel key " + s.id }
func (s *TunnelAuthSigner) GoString() string { return s.String() }

// VerifyTunnelAuth reports whether sig is k's signature of the tunnel
// authentication message msg. A config signature by the same ML-DSA key
// does not verify (TunnelAuthContext). It never panics.
func VerifyTunnelAuth(k TrustedKey, msg, sig []byte) bool {
	switch k.Alg {
	case AlgEd25519:
		return ed25519Verify(k.Pub, msg, sig)
	case AlgMLDSA65:
		return verifyMLDSA65(k.Pub, msg, sig, TunnelAuthContext)
	}
	return false
}
