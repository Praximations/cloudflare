package control

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/Praximations/cloudflare/internal/certs"
	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/store"
)

// ---- what the report reads from the store ---------------------------------------

// cryptoStoreFacts is what the report reads from the store, in one View.
// It holds no secret: the documents with private material (certificates,
// the dev CA, the platform secret) are decoded into structs that have no
// field for it, and tokens only into what counts them.
type cryptoStoreFacts struct {
	epoch         string
	rev           model.Rev
	zones         map[string]string // zone ID -> name
	certs         []*cryptoCert
	devCA         *cryptoDevCA // nil: none stored
	secret        *cryptoSecret
	nodes         []cryptoNode
	joinTokens    []cryptoJoinToken
	tunnels       []cryptoTunnel
	access        cryptoAccess
	serviceTokens []cryptoServiceToken
}

// cryptoCert is a stored certificate without its key.
type cryptoCert struct {
	id, zoneID, source, issuer, status string
	hostnames                          []string
	hasChain, hasKey                   bool
	attempts                           int
	chain                              *cryptoChain // nil without a chain
}

// cryptoDevCA is the stored dev CA's certificate.
type cryptoDevCA struct {
	createdAt time.Time
	chain     *cryptoChain // nil when undecodable
}

// cryptoSecret is the stored platform secret's metadata (never the value).
type cryptoSecret struct {
	since time.Time // when the current secret became current
	// rotation is the rotation in progress as stored; nil when none (or
	// when it does not decode). The live report shows
	// PlatformSecretStatus instead.
	rotation *crRotation
}

// crRotation is what the report reads of a stored secretRotation.
type crRotation struct {
	Format     int       `json:"format"`
	Phase      string    `json:"phase"`
	StartedAt  time.Time `json:"started_at"`
	PhaseSince time.Time `json:"phase_since"`
	RetireAt   time.Time `json:"retire_at"`
}

type cryptoNode struct {
	id, state  string
	created    time.Time
	hasToken   bool
	tokenUntil time.Time
}

type cryptoJoinToken struct {
	expires       time.Time
	maxUses, uses int
}

type cryptoTunnel struct {
	id         string
	auth       string   // "" (secret) or the tunnel-keys auth mode
	keyAlgs    []string // registered public keys' algorithms
	keyIDs     []string // and IDs
	graceUntil time.Time
}

type cryptoAccess struct {
	validators, jwtZones int
	jwtKeys              map[string]int // by JWS algorithm
	caZones              int
	cas                  []keyDesc // client CA certificates' keys
	casUnparsable        int
}

type cryptoServiceToken struct {
	expires *time.Time
}

// present records whether a JSON value is a non-empty string, without
// keeping (or copying) the value: it reads the fields that hold private
// material or digests (key_pem, token_sha256, secret_sha256).
type present bool

func (p *present) UnmarshalJSON(b []byte) error {
	*p = present(!bytes.Equal(b, []byte(`""`)) && !bytes.Equal(b, []byte("null")))
	return nil
}

// The narrow documents the report decodes. Each lists only the fields it
// reads; none has a field for a private key, a secret or a digest value.
type (
	crZoneDoc struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	crCertDoc struct {
		ID        string   `json:"id"`
		ZoneID    string   `json:"zone_id"`
		Hostnames []string `json:"hostnames"`
		Source    string   `json:"source"`
		Issuer    string   `json:"issuer"`
		Status    string   `json:"status"`
		ChainPEM  string   `json:"chain_pem"`
		KeyPEM    present  `json:"key_pem"`
		Attempts  int      `json:"attempts"`
	}
	crDevCADoc struct {
		CreatedAt time.Time `json:"created_at"`
		Data      struct {
			CertPEM string `json:"cert_pem"`
		} `json:"data"`
	}
	// crSecretDoc reads the item's creation and, when present, data member
	// secret_since: when the current secret became current (a rotation
	// keeps the item, and so its created_at; secret.go). Never the secret
	// members.
	crSecretDoc struct {
		CreatedAt time.Time       `json:"created_at"`
		Data      json.RawMessage `json:"data"`
	}
	crNodeDoc struct {
		ID             string    `json:"id"`
		State          string    `json:"state"`
		Token          present   `json:"token_sha256"`
		TokenExpiresAt time.Time `json:"token_expires_at"`
		CreatedAt      time.Time `json:"created_at"`
	}
	crJoinTokenDoc struct {
		ExpiresAt time.Time `json:"expires_at"`
		MaxUses   int       `json:"max_uses"`
		Uses      int       `json:"uses"`
	}
	// crTunnelDoc reads the auth mode, the registered keys' IDs and
	// algorithms and the previous secret's grace end that package
	// tunnel-keys adds to model.Tunnel ("" and none in older records).
	crTunnelDoc struct {
		ID             string    `json:"id"`
		Auth           string    `json:"auth"`
		PreviousExpiry time.Time `json:"previous_secret_expires_at"`
		Keys           []struct {
			ID  string `json:"id"`
			Alg string `json:"alg"`
		} `json:"keys"`
	}
	crAccessDoc struct {
		JWT []struct {
			JWKS string `json:"jwks"`
		} `json:"jwt"`
		ClientCAs string `json:"client_cas"`
	}
	crServiceTokenDoc struct {
		ExpiresAt *time.Time `json:"expires_at"`
	}
)

// crDecodeAll decodes every document of kind into a new T.
func crDecodeAll[T any](tx store.Tx, kind string) ([]T, error) {
	docs, err := tx.List(kind, "")
	if err != nil {
		return nil, err
	}
	out := make([]T, 0, len(docs))
	for _, d := range docs {
		var v T
		if err := json.Unmarshal(d.Data, &v); err != nil {
			// Never the decoder's text: it may quote the document.
			return nil, fmt.Errorf("control: crypto report: the stored %s/%s does not decode", kind, d.ID)
		}
		out = append(out, v)
	}
	return out, nil
}

// readCryptoStoreFacts reads what the report needs from st in one View,
// then parses certificates after the View returned (no store lock held
// while parsing). cache holds chains parsed before, by the SHA-256 of
// their PEM (certificates do not change for a given PEM); the returned map
// holds those of st's certificates only, so it is bounded by them.
func readCryptoStoreFacts(ctx context.Context, st store.Store, cache map[[32]byte]*cryptoChain) (*cryptoStoreFacts, map[[32]byte]*cryptoChain, error) {
	f := &cryptoStoreFacts{epoch: st.Epoch(), zones: map[string]string{}}
	var (
		certDocs   []crCertDoc
		devCA      *crDevCADoc
		devCABad   bool
		accessDocs []crAccessDoc
	)
	err := st.View(ctx, func(tx store.Tx) error {
		f.rev = tx.Rev()
		zones, err := crDecodeAll[crZoneDoc](tx, model.KindZone)
		if err != nil {
			return err
		}
		for _, z := range zones {
			f.zones[z.ID] = z.Name
		}
		if certDocs, err = crDecodeAll[crCertDoc](tx, model.KindCertificate); err != nil {
			return err
		}
		switch d, err := tx.Get(model.KindSystem, devCAItemID); {
		case err == nil:
			var v crDevCADoc
			if json.Unmarshal(d.Data, &v) != nil {
				devCABad = true
			} else {
				devCA = &v
			}
		case !isNotFound(err):
			return err
		}
		switch d, err := tx.Get(model.KindSystem, platformSecretItemID); {
		case err == nil:
			var v crSecretDoc
			if json.Unmarshal(d.Data, &v) != nil {
				return fmt.Errorf("control: crypto report: the stored platform secret item does not decode")
			}
			f.secret = &cryptoSecret{since: v.CreatedAt}
			// As readSecretDoc: secret_since when set, else the item's
			// creation (documents written before rotation support). Read
			// leniently: the age is not worth failing the report.
			var data struct {
				SecretSince time.Time `json:"secret_since"`
			}
			if json.Unmarshal(v.Data, &data) == nil && !data.SecretSince.IsZero() {
				f.secret.since = data.SecretSince
			}
			var rot struct {
				Rotation *crRotation `json:"rotation"`
			}
			if json.Unmarshal(v.Data, &rot) == nil {
				f.secret.rotation = rot.Rotation
			}
		case !isNotFound(err):
			return err
		}
		nodes, err := crDecodeAll[crNodeDoc](tx, model.KindNode)
		if err != nil {
			return err
		}
		for _, n := range nodes {
			f.nodes = append(f.nodes, cryptoNode{id: n.ID, state: n.State, created: n.CreatedAt, hasToken: bool(n.Token), tokenUntil: n.TokenExpiresAt})
		}
		jts, err := crDecodeAll[crJoinTokenDoc](tx, model.KindJoinToken)
		if err != nil {
			return err
		}
		for _, j := range jts {
			f.joinTokens = append(f.joinTokens, cryptoJoinToken{expires: j.ExpiresAt, maxUses: j.MaxUses, uses: j.Uses})
		}
		tns, err := crDecodeAll[crTunnelDoc](tx, model.KindTunnel)
		if err != nil {
			return err
		}
		for _, t := range tns {
			ct := cryptoTunnel{id: t.ID, auth: t.Auth, graceUntil: t.PreviousExpiry}
			for _, k := range t.Keys {
				ct.keyAlgs, ct.keyIDs = append(ct.keyAlgs, k.Alg), append(ct.keyIDs, k.ID)
			}
			f.tunnels = append(f.tunnels, ct)
		}
		if accessDocs, err = crDecodeAll[crAccessDoc](tx, model.KindAccessConfig); err != nil {
			return err
		}
		sts, err := crDecodeAll[crServiceTokenDoc](tx, model.KindServiceToken)
		if err != nil {
			return err
		}
		for _, s := range sts {
			f.serviceTokens = append(f.serviceTokens, cryptoServiceToken{expires: s.ExpiresAt})
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}

	parsed := make(map[[32]byte]*cryptoChain, len(certDocs))
	chainOf := func(pemText string) *cryptoChain {
		key := sha256.Sum256([]byte(pemText))
		if ch, ok := parsed[key]; ok {
			return ch
		}
		ch, ok := cache[key]
		if !ok {
			ch = parseCryptoChain(pemText)
		}
		if len(parsed) < maxCryptoParseCached {
			parsed[key] = ch
		}
		return ch
	}
	for _, d := range certDocs {
		c := &cryptoCert{
			id: d.ID, zoneID: d.ZoneID, source: d.Source, issuer: d.Issuer, status: d.Status,
			hostnames: d.Hostnames, hasChain: d.ChainPEM != "", hasKey: bool(d.KeyPEM), attempts: d.Attempts,
		}
		if c.hasChain {
			c.chain = chainOf(d.ChainPEM)
		}
		f.certs = append(f.certs, c)
	}
	switch {
	case devCABad:
		f.devCA = &cryptoDevCA{}
	case devCA != nil:
		f.devCA = &cryptoDevCA{createdAt: devCA.CreatedAt}
		if ch := parseCryptoChain(devCA.Data.CertPEM); ch.err == "" {
			f.devCA.chain = ch
		}
	}
	f.access = readCryptoAccess(accessDocs)
	return f, parsed, nil
}

// isNotFound reports whether err is store.ErrNotFound.
func isNotFound(err error) bool { return errors.Is(err, store.ErrNotFound) }

// readCryptoAccess counts the access configurations' public keys.
func readCryptoAccess(docs []crAccessDoc) cryptoAccess {
	a := cryptoAccess{jwtKeys: map[string]int{}}
	for _, d := range docs {
		if len(d.JWT) > 0 {
			a.jwtZones++
		}
		for _, v := range d.JWT {
			a.validators++
			var set struct {
				Keys []struct {
					Kty string `json:"kty"`
					Alg string `json:"alg"`
				} `json:"keys"`
			}
			if json.Unmarshal([]byte(v.JWKS), &set) != nil {
				continue
			}
			for _, k := range set.Keys {
				alg := k.Alg
				if alg == "" {
					alg = map[string]string{"RSA": "RS256", "EC": "ES256", "OKP": "EdDSA"}[k.Kty]
				}
				if alg == "" {
					alg = "unknown"
				}
				a.jwtKeys[alg]++
			}
		}
		if d.ClientCAs == "" {
			continue
		}
		a.caZones++
		cas, err := model.ParseClientCAs(d.ClientCAs)
		if err != nil {
			a.casUnparsable++
			continue
		}
		for _, c := range cas {
			a.cas = append(a.cas, describeKey(c.PublicKey))
		}
	}
	return a
}

// ---- keys and chains ------------------------------------------------------------

// keyDesc describes a public key.
type keyDesc struct {
	alg, params string
	token       string // short, for group names: ecdsa-p256, rsa-2048, ed25519, mldsa65, unknown
	quantum     string
	status      string // "" or CryptoOK when nothing is wrong with it
	reason      string // why status is not ok
}

// minRSABits is the smallest RSA modulus the report does not flag.
const minRSABits = 2048

// describeKey describes pub: algorithm, size or parameter set, quantum
// class, and a status for keys below current minimums (RSA under 2048
// bits) or of a type the report does not classify.
func describeKey(pub crypto.PublicKey) keyDesc {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if k == nil || k.Curve == nil {
			break
		}
		name := k.Curve.Params().Name
		d := keyDesc{alg: "ECDSA", params: name, token: "ecdsa-" + strings.ToLower(strings.ReplaceAll(name, "-", "")), quantum: QuantumClassical}
		switch name {
		case "P-256", "P-384", "P-521":
		default:
			d.status, d.reason = CryptoWarn, "an ECDSA curve the report does not classify"
		}
		return d
	case *rsa.PublicKey:
		if k == nil || k.N == nil {
			break
		}
		bits := k.N.BitLen()
		d := keyDesc{alg: "RSA", params: fmt.Sprintf("%d bits", bits), token: fmt.Sprintf("rsa-%d", bits), quantum: QuantumClassical}
		if bits < minRSABits {
			d.status, d.reason = CryptoBad, fmt.Sprintf("RSA keys of %d bits are below the 2048-bit minimum (NIST SP 800-131A): replace it", bits)
		}
		return d
	case ed25519.PublicKey:
		if len(k) != ed25519.PublicKeySize {
			break
		}
		return keyDesc{alg: "Ed25519", params: "Curve25519", token: "ed25519", quantum: QuantumClassical}
	case *mldsa.PublicKey:
		if k == nil {
			break
		}
		var params mldsa.Parameters
		switch len(k.Bytes()) { // Parameters panics on a zero key
		case mldsa.MLDSA44PublicKeySize, mldsa.MLDSA65PublicKeySize, mldsa.MLDSA87PublicKeySize:
			params = k.Parameters()
		default:
			return keyDesc{alg: "ML-DSA", params: "malformed", token: "unknown", status: CryptoWarn, reason: "a malformed ML-DSA public key"}
		}
		name := params.String()
		return keyDesc{alg: "ML-DSA", params: name, token: strings.ToLower(strings.ReplaceAll(name, "-", "")), quantum: QuantumPost}
	}
	return keyDesc{alg: fmt.Sprintf("%T", pub), token: "unknown", status: CryptoWarn, reason: "a key type the report does not classify"}
}

// sigQuantum classifies a certificate signature algorithm.
func sigQuantum(a x509.SignatureAlgorithm) string {
	switch a {
	case x509.MLDSA44, x509.MLDSA65, x509.MLDSA87:
		return QuantumPost
	case x509.UnknownSignatureAlgorithm:
		return ""
	}
	return QuantumClassical
}

// weakerQuantum returns the weaker of two quantum classes of one chain:
// classical over unknown ("") over post-quantum.
func weakerQuantum(a, b string) string {
	rankQ := func(q string) int {
		switch q {
		case QuantumClassical:
			return 0
		case "":
			return 1
		}
		return 2
	}
	if rankQ(b) < rankQ(a) {
		return b
	}
	return a
}

// cryptoChain is a parsed certificate chain (leaf first), without keys.
type cryptoChain struct {
	err                 string // why it does not parse ("" when it does)
	leaf                keyDesc
	sans                []string // the leaf's DNS names, canonical
	subjectCN, issuerCN string
	notBefore, notAfter time.Time // the leaf's
	fingerprint         string    // "sha256:" + hex of the leaf's DER
	sigAlg              string    // the leaf's signature algorithm
	// quantum is the weakest of the leaf's key and the signatures of the
	// chain (a self-signed certificate's signature over itself excluded):
	// a post-quantum key signed with a classical signature does not
	// authenticate post-quantum.
	quantum string
	sigNote string // why quantum is weaker than the leaf's key
	rest    []*x509.Certificate
}

// parseCryptoChain parses a PEM chain (certs.ParseChainPEM).
func parseCryptoChain(pemText string) *cryptoChain {
	chain, err := certs.ParseChainPEM([]byte(pemText))
	if err != nil {
		return &cryptoChain{err: "the certificate chain does not parse", leaf: keyDesc{token: "unparsable"}}
	}
	return analyzeChain(chain)
}

// analyzeChain describes chain (leaf first; at least one certificate).
func analyzeChain(chain []*x509.Certificate) *cryptoChain {
	leaf := chain[0]
	sum := sha256.Sum256(leaf.Raw)
	ch := &cryptoChain{
		leaf:        describeKey(leaf.PublicKey),
		subjectCN:   leaf.Subject.CommonName,
		issuerCN:    leaf.Issuer.CommonName,
		notBefore:   leaf.NotBefore,
		notAfter:    leaf.NotAfter,
		fingerprint: "sha256:" + hex.EncodeToString(sum[:]),
		sigAlg:      leaf.SignatureAlgorithm.String(),
		rest:        chain[1:],
	}
	seen := map[string]bool{}
	for _, n := range leaf.DNSNames {
		n = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(n), "."))
		if n != "" && !seen[n] {
			seen[n] = true
			ch.sans = append(ch.sans, n)
		}
	}
	ch.quantum = ch.leaf.quantum
	for _, c := range chain {
		if bytes.Equal(c.RawSubject, c.RawIssuer) {
			continue // self-signed: its signature over itself authenticates nothing
		}
		q := sigQuantum(c.SignatureAlgorithm)
		if w := weakerQuantum(ch.quantum, q); w != ch.quantum {
			ch.quantum = w
			if ch.sigNote == "" {
				ch.sigNote = fmt.Sprintf("%s key, signed with %s by %q: authentication is not post-quantum",
					ch.leaf.alg, c.SignatureAlgorithm, c.Issuer.CommonName)
			}
		}
	}
	return ch
}

// fingerprintSPKI returns "sha256:" + hex of pub's SubjectPublicKeyInfo.
func fingerprintSPKI(pub crypto.PublicKey) string {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(der)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// expiry fills it's NotAfter and DaysLeft.
func (b *cryptoBuilder) expiry(it *CryptoItem, t time.Time) {
	if t.IsZero() {
		return
	}
	it.NotAfter = t.UTC()
	d := daysLeft(t, b.src.now)
	it.DaysLeft = &d
}

// ---- signing --------------------------------------------------------------------

// signingAlgs describes the registered signature algorithms of config
// signing keys.
func signingAlg(alg string) (name, params, quantum string, ok bool) {
	switch alg {
	case edgeconfig.AlgEd25519:
		return "Ed25519", fmt.Sprintf("%d-byte public key, %d-byte signatures", ed25519.PublicKeySize, ed25519.SignatureSize), QuantumClassical, true
	case edgeconfig.AlgMLDSA65:
		p := mldsa.MLDSA65()
		return "ML-DSA-65", fmt.Sprintf("FIPS 204, %d-byte public key, %d-byte signatures", p.PublicKeySize(), p.SignatureSize()), QuantumPost, true
	}
	return alg, "", "", false
}

// signingAlgs lists the config signing algorithms the report classifies
// (TestCryptoMirrorsEdgeConstants checks every one is).
var signingAlgs = []string{edgeconfig.AlgEd25519, edgeconfig.AlgMLDSA65}

func (b *cryptoBuilder) signing() {
	g := b.src.signer
	parent := CryptoItem{
		Section: "signing", Name: "config_signing", Count: len(g.signers), Status: CryptoOK,
		UsedFor: "signs every published config; edges verify it with -trusted-key-file and enforce -require-sig-alg",
	}
	var names []string
	hasEd, hasML := false, false
	var rows []CryptoItem
	for i, s := range g.signers {
		alg := s.Alg()
		name, params, q, ok := signingAlg(alg)
		if !slices.Contains(names, name) {
			names = append(names, name)
		}
		hasEd = hasEd || alg == edgeconfig.AlgEd25519
		hasML = hasML || alg == edgeconfig.AlgMLDSA65
		it := CryptoItem{
			Section: "signing", Name: "signing_key:" + g.ids[i], Group: "config_signing",
			Algorithm: name, Params: params, KeyID: g.ids[i], Quantum: q, Status: CryptoOK,
			UsedFor: "signs every published config", keys: 1,
		}
		if fp, err := edgeconfig.PublicKeyFingerprint(alg, s.Public()); err == nil {
			it.Fingerprint, it.FingerprintOf = fp, FingerprintOfPublicKey
		}
		if !ok {
			it.Status, it.Reason = CryptoWarn, "a signature algorithm the report does not classify"
		}
		rows = append(rows, it)
	}
	for i := range rows {
		switch rows[i].Quantum {
		case QuantumClassical:
			if hasML {
				rows[i].Reason = "not post-quantum; configs also carry an ML-DSA-65 signature"
			} else {
				rows[i].Reason = "not post-quantum; add an ML-DSA-65 key and dual-sign (platform keygen -alg mldsa65, a second -signing-key-file)"
			}
		case QuantumPost:
			rows[i].Reason = "post-quantum; protects only edges that require mldsa65 (-require-sig-alg mldsa65)"
		}
		// AddTunnelKey refuses this control plane's signing keys, but a key
		// can become one after it was registered.
		if on := b.tunnelsWithKey(rows[i].KeyID); on != "" {
			rows[i].Status = CryptoWarn
			rows[i].Reason = "also a connector key of " + on + ": whoever has that connector's key file can sign configs for every edge; " +
				"give the connector a key of its own and replace this one; " + rows[i].Reason
		}
	}
	parent.Algorithm = strings.Join(names, " + ")
	switch {
	case len(g.signers) == 0:
		parent.Status, parent.Reason = CryptoWarn, unsignedWarning
	case hasEd && hasML:
		parent.Quantum = QuantumHybrid
		parent.Reason = "dual-signed with Ed25519 and ML-DSA-65: post-quantum only on edges that require mldsa65 (-require-sig-alg mldsa65)"
	case hasML:
		parent.Quantum = QuantumPost
		parent.Reason = "signed with ML-DSA-65: post-quantum on edges that require mldsa65"
	case hasEd:
		parent.Quantum = QuantumClassical
		parent.Reason = "signed with Ed25519 only: not post-quantum; add an ML-DSA-65 key to dual-sign"
	default:
		parent.Reason = "signed with algorithms the report does not classify"
	}
	if b.src.haveEdges && len(g.signers) > 0 {
		ks := b.src.keysSince
		if ks.Rev == 0 {
			parent.Reason += "; no revision has been signed with all these keys yet"
		} else {
			on, older := 0, 0
			for _, e := range b.src.edges {
				if !e.Live {
					continue
				}
				if e.Applied.Epoch == ks.Epoch && e.Applied.Rev >= ks.Rev {
					on++
				} else {
					older++
				}
			}
			parent.Counts = map[string]uint64{"edges_on_all_keys": uint64(on), "edges_older": uint64(older)}
			parent.Reason += fmt.Sprintf("; every config since revision %d carries all these signatures: %d of %d live edges run revision %d or later",
				ks.Rev, on, on+older, ks.Rev)
		}
	}
	b.add(parent)
	for _, r := range rows {
		b.add(r)
	}
}

// tunnelsWithKey names the tunnels connector key id is registered on, ""
// when there is none.
func (b *cryptoBuilder) tunnelsWithKey(id string) string {
	const named = 3
	var on []string
	n := 0
	for _, t := range b.src.store.tunnels {
		if slices.Contains(t.keyIDs, id) {
			if n++; n <= named {
				on = append(on, t.id)
			}
		}
	}
	if n == 0 {
		return ""
	}
	out := "tunnel " + strings.Join(on, ", ")
	if n > named {
		out += fmt.Sprintf(" and %d more", n-named)
	}
	return out
}

// ---- the API listener ------------------------------------------------------------

func (b *cryptoBuilder) apiListener() {
	if !b.src.crypto.Known {
		return
	}
	l := b.src.crypto.Listener
	if l == nil {
		b.note("the API listener's facts were not given: api_listener and kex_listener omitted")
		return
	}
	if len(l.Chain) == 0 {
		it := CryptoItem{Section: "api_listener", Name: "api_listener", Algorithm: "none", Params: "plain HTTP",
			UsedFor: "API and edge endpoints at " + l.Addr, Status: CryptoOK, Reason: "plain HTTP on a loopback address only"}
		if !l.Loopback {
			it.Status = CryptoBad
			it.Reason = "plain HTTP on a non-loopback address (-insecure-plaintext): admin tokens, node tokens and configs (with private keys) cross the network in clear text"
		}
		b.add(it)
		return
	}
	now := b.src.now
	ch := analyzeChain(l.Chain)
	host := ch.subjectCN
	if len(ch.sans) > 0 {
		host = ch.sans[0]
	}
	it := CryptoItem{
		Section: "api_listener", Name: "api_listener_cert", Algorithm: ch.leaf.alg, Params: ch.leaf.params,
		Fingerprint: ch.fingerprint, FingerprintOf: FingerprintOfCertificate, Quantum: ch.quantum,
		UsedFor: fmt.Sprintf("API and edge endpoints at %s (-tls-cert-file; %s)", l.Addr, host), Status: CryptoOK, keys: 1,
	}
	b.expiry(&it, ch.notAfter)
	date := ch.notAfter.UTC().Format(time.DateOnly)
	var reasons []string
	switch {
	case now.After(ch.notAfter):
		it.Status = CryptoBad
		reasons = append(reasons, "the certificate expired on "+date+": clients refuse the listener's handshakes; replace -tls-cert-file and restart")
	case now.Before(ch.notBefore):
		it.Status = CryptoBad
		reasons = append(reasons, "the certificate is not valid before "+ch.notBefore.UTC().Format(time.DateOnly))
	case ch.notAfter.Sub(now) <= ListenerCertWarnBefore:
		it.Status = CryptoWarn
		reasons = append(reasons, fmt.Sprintf("the certificate expires in %d days (on %s): the listener reads its certificate only at start: replace the file and restart", daysLeft(ch.notAfter, now), date))
	default:
		reasons = append(reasons, fmt.Sprintf("expires in %d days", daysLeft(ch.notAfter, now)))
	}
	if ch.leaf.status != "" && ch.leaf.status != CryptoOK {
		it.Status = worst(it.Status, ch.leaf.status)
		reasons = append(reasons, ch.leaf.reason)
	}
	for _, c := range ch.rest {
		if c.NotAfter.Before(ch.notAfter) {
			it.Status = worst(it.Status, CryptoWarn)
			reasons = append(reasons, fmt.Sprintf("the chain's %q ends on %s, before the leaf: clients that cannot build another path fail after that date",
				c.Subject.CommonName, c.NotAfter.UTC().Format(time.DateOnly)))
		}
	}
	reasons = append(reasons, fmt.Sprintf("signed with %s by %q", ch.sigAlg, ch.issuerCN))
	if ch.sigNote != "" {
		reasons = append(reasons, ch.sigNote)
	}
	it.Reason = strings.Join(reasons, "; ")
	b.add(it)
}

// ---- the dev CA ------------------------------------------------------------------

func (b *cryptoBuilder) devCA() {
	d := b.src.store.devCA
	used := "issues zone certificates (issuer devca); served at GET /api/v1/dev_ca and written to devca.pem next to the store"
	if !b.src.devCAEnabled {
		used = "stored, but the devca issuer is not enabled (-dev-ca): certificates it issued may still be served"
	}
	if d == nil {
		if b.src.devCAEnabled {
			b.add(CryptoItem{Section: "dev_ca", Name: "dev_ca", Algorithm: "ECDSA", Params: "P-256", UsedFor: used, Status: CryptoOK,
				Reason: "not created yet: the first start with -dev-ca creates it (ECDSA P-256, valid 10 years)"})
		}
		return
	}
	if d.chain == nil {
		b.add(CryptoItem{Section: "dev_ca", Name: "dev_ca", UsedFor: used, Status: CryptoBad,
			Reason: "the stored dev CA certificate cannot be decoded"})
		return
	}
	ch := d.chain
	it := CryptoItem{
		Section: "dev_ca", Name: "dev_ca", Algorithm: ch.leaf.alg, Params: ch.leaf.params,
		Fingerprint: ch.fingerprint, FingerprintOf: FingerprintOfCertificate, UsedFor: used,
		CreatedAt: d.createdAt.UTC(), Quantum: ch.quantum, keys: 1,
	}
	b.expiry(&it, ch.notAfter)
	it.Status, it.Reason = devCAExpiry(ch.notAfter, b.src.now)
	if ch.leaf.status != "" && ch.leaf.status != CryptoOK {
		it.Status = worst(it.Status, ch.leaf.status)
		it.Reason += "; " + ch.leaf.reason
	}
	b.add(it)
}

// ---- ACME ------------------------------------------------------------------------

func (b *cryptoBuilder) acme() {
	a := b.src.crypto.ACME
	if !b.src.crypto.Known || a == nil {
		return
	}
	used := "ACME account at " + certs.RedactURL(a.Directory)
	if p := b.path(a.KeyFile); p != "" {
		used += " (key file " + p + ")"
	}
	it := CryptoItem{Section: "acme", Name: "acme_account_key", UsedFor: used, Status: CryptoOK}
	pub, asLoaded := a.Public, false
	if b.src.source == CryptoSourceLive {
		if b.src.acmeCurrent != nil {
			pub = b.src.acmeCurrent
		} else {
			asLoaded = true
		}
	}
	var reasons []string
	switch {
	case a.KeyMissing && pub == nil:
		it.Algorithm, it.Params = "ECDSA", "P-256"
		reasons = append(reasons, "the key file does not exist: a start creates an ECDSA P-256 key there (mode 0600)")
	case pub == nil:
		it.Status = CryptoWarn
		reasons = append(reasons, "the account key is not known")
	default:
		k := describeKey(pub)
		it.Algorithm, it.Params, it.Quantum, it.keys = k.alg, k.params, k.quantum, 1
		it.Fingerprint, it.FingerprintOf = fingerprintSPKI(pub), FingerprintOfSPKI
		if it.Fingerprint == "" {
			it.FingerprintOf = ""
		}
		reasons = append(reasons, "not post-quantum: ACME has no post-quantum account key type")
		if k.status != "" && k.status != CryptoOK {
			it.Status = worst(it.Status, k.status)
			reasons = append(reasons, k.reason)
		}
		if asLoaded {
			reasons = append(reasons, "as loaded at start")
		}
	}
	if a.Pending != "" {
		it.Status = worst(it.Status, CryptoWarn)
		p := b.path(a.Pending)
		if p == "" {
			p = "next to the key file"
		}
		who := "a running control plane"
		if b.src.source == CryptoSourceLive {
			who = "the control plane"
		}
		reasons = append(reasons, "a key rollover is pending ("+p+"): the CA may already hold the pending key instead; "+who+
			" asks it at start and then every minute, and settles on the key it knows (GET /api/v1/acme_account)")
	}
	it.Reason = strings.Join(reasons, "; ")
	b.add(it)
}

// ---- zone certificates -------------------------------------------------------------

// crCandidate is a certificate an edge would accept for a name: the edges'
// proxy.CertCandidate, built from what compile publishes.
type crCandidate struct {
	cert                *cryptoCert
	priority            int
	notBefore, notAfter time.Time
}

// crCertGroup is the candidate list of one or more names (names whose
// candidates are the same certificates in the same order share one).
type crCertGroup struct {
	names   []string
	order   []*crCandidate
	byStart []*crCandidate
}

// maxCryptoCertSANs mirrors the edges' bound on a certificate's DNS names
// (internal/edge/proxy maxCertSANs): a certificate with more is skipped.
const maxCryptoCertSANs = 50

// certLeadFor is the edges' certLead with the report's constants.
func certLeadFor(c *crCandidate) time.Duration {
	validity := c.notAfter.Sub(c.notBefore)
	if validity <= 0 {
		return CertExpiryWarning
	}
	share := min(time.Duration(float64(validity)*CertExpiryWarningFraction), CertExpiryWarningFractionMax)
	return max(CertExpiryWarning, share)
}

// crCoverageEnd is the edges' coverageEnd: the candidate whose expiry ends
// the coverage that starts with from.
func crCoverageEnd(byStart []*crCandidate, from *crCandidate) *crCandidate {
	last := from
	for _, c := range byStart {
		if c.notBefore.After(last.notAfter) {
			break
		}
		if c.notAfter.After(last.notAfter) {
			last = c
		}
	}
	return last
}

// crCertGroups builds the candidate lists the edges build from the
// published certificates (internal/edge/proxy buildCerts and
// CertCandidates, internal/edge certGroups): exact names get their own
// certificates, then their parent's wildcard; a wildcard stands for the
// names only it covers; each list is sorted by priority (uploaded 2,
// managed 1), then NotAfter, both descending, then ID.
func crCertGroups(served []*crCandidate) []*crCertGroup {
	exact := map[string][]*crCandidate{}
	wild := map[string][]*crCandidate{}
	for _, c := range served {
		for _, name := range c.cert.chain.sans {
			if parent, ok := strings.CutPrefix(name, "*."); ok {
				if parent != "" && !strings.Contains(parent, "*") && !strings.HasPrefix(parent, ".") {
					wild[parent] = append(wild[parent], c)
				}
				continue
			}
			if !strings.Contains(name, "*") && !strings.HasPrefix(name, ".") && !strings.Contains(name, "..") && len(name) <= 253 {
				exact[name] = append(exact[name], c)
			}
		}
	}
	sortCands := func(list []*crCandidate) {
		slices.SortStableFunc(list, func(a, b *crCandidate) int {
			if a.priority != b.priority {
				return b.priority - a.priority
			}
			if c := b.notAfter.Compare(a.notAfter); c != 0 {
				return c
			}
			return strings.Compare(a.cert.id, b.cert.id)
		})
	}
	for _, m := range []map[string][]*crCandidate{exact, wild} {
		for _, list := range m {
			sortCands(list)
		}
	}
	cands := map[string][]*crCandidate{}
	for name, list := range exact {
		var w []*crCandidate
		if i := strings.IndexByte(name, '.'); i >= 0 && i+1 < len(name) {
			w = wild[name[i+1:]]
		}
		cands[name] = append(slices.Clone(list), w...)
	}
	for parent, list := range wild {
		cands["*."+parent] = list
	}
	var groups []*crCertGroup
	byKey := map[string]*crCertGroup{}
	for _, name := range slices.Sorted(maps.Keys(cands)) {
		list := cands[name]
		var key strings.Builder
		for _, c := range list {
			key.WriteString(c.cert.id)
			key.WriteByte(0)
		}
		if g, ok := byKey[key.String()]; ok {
			g.names = append(g.names, name)
			continue
		}
		byStart := slices.Clone(list)
		slices.SortStableFunc(byStart, func(a, b *crCandidate) int { return a.notBefore.Compare(b.notBefore) })
		g := &crCertGroup{names: []string{name}, order: list, byStart: byStart}
		byKey[key.String()] = g
		groups = append(groups, g)
	}
	return groups
}

// crCertVerdict is what the edges' rule says of one certificate that ends
// a name's coverage.
type crCertVerdict struct {
	cert   *cryptoCert
	cand   *crCandidate
	status string
	names  []string // the names whose coverage it ends
	lead   time.Duration
}

// judgeCertGroups applies the edges' certAlarms rule at now: a name
// without a candidate valid now is served a certificate outside its
// validity as a last resort (cert_expired: bad); a name whose coverage
// ends within the lead is cert_expiring (warn). It returns the verdict of
// every certificate that ends a name's coverage, by certificate ID, and
// the number of names of each status.
func judgeCertGroups(groups []*crCertGroup, now time.Time) (map[string]*crCertVerdict, map[string]int) {
	out := map[string]*crCertVerdict{}
	names := map[string]int{}
	note := func(c *crCandidate, status string, g *crCertGroup) {
		v := out[c.cert.id]
		if v == nil {
			v = &crCertVerdict{cert: c.cert, cand: c, status: CryptoOK, lead: certLeadFor(c)}
			out[c.cert.id] = v
		}
		v.status = worst(v.status, status)
		v.names = append(v.names, g.names...)
		names[status] += len(g.names)
	}
	for _, g := range groups {
		served := -1
		for i, c := range g.order {
			if !now.Before(c.notBefore) && !now.After(c.notAfter) {
				served = i
				break
			}
		}
		if served < 0 {
			note(g.order[0], CryptoBad, g)
			continue
		}
		last := crCoverageEnd(g.byStart, g.order[served])
		if last.notAfter.Sub(now) <= certLeadFor(last) {
			note(last, CryptoWarn, g)
		} else {
			note(last, CryptoOK, g)
		}
	}
	return out, names
}

func (b *cryptoBuilder) zoneCertificates() {
	f, now := b.src.store, b.src.now
	sum := CryptoItem{Section: "zone_certificates", Name: "zone_certificates", Count: len(f.certs), Status: CryptoOK,
		UsedFor: "certificates the edges serve for zone hostnames"}
	counts := map[string]uint64{}
	var served []*crCandidate
	type groupAcc struct {
		item  CryptoItem
		count int
		bad   int
		warn  int
	}
	groups := map[string]*groupAcc{}
	unservable, unparsable := 0, 0
	quantum := ""
	for _, c := range f.certs {
		counts[c.status]++
		if c.source == string(model.CertManaged) && c.attempts >= warnAttempts {
			counts["issuance_failing"]++
		}
		// What compile publishes (compileCerts): known zone, chain and key,
		// active or expired.
		if _, ok := f.zones[c.zoneID]; !ok || !c.hasChain || !c.hasKey ||
			(c.status != string(model.CertActive) && c.status != string(model.CertExpired)) {
			continue
		}
		counts["published"]++
		issuer := c.issuer
		if c.source == string(model.CertUploaded) || issuer == "" {
			issuer = c.source
		}
		ch := c.chain
		gname := "zone_certificates:" + ch.leaf.token + ":" + issuer
		ga := groups[gname]
		if ga == nil {
			ga = &groupAcc{item: CryptoItem{
				Section: "zone_certificates", Name: gname, Group: "zone_certificates",
				Algorithm: ch.leaf.alg, Params: ch.leaf.params, Quantum: ch.quantum,
				UsedFor: "zone certificates: " + c.source + "/" + issuer, Status: CryptoOK,
			}}
			groups[gname] = ga
		}
		ga.count++
		ga.item.Quantum = weakerQuantum(ga.item.Quantum, ch.quantum)
		if ch.err != "" {
			unparsable++
			ga.warn++
			ga.item.Quantum = ""
			continue
		}
		switch ch.leaf.status {
		case CryptoBad:
			ga.bad++
		case CryptoWarn:
			ga.warn++
		}
		if len(ch.sans) == 0 || len(ch.sans) > maxCryptoCertSANs {
			unservable++
			continue
		}
		if quantum == "" && len(served) == 0 {
			quantum = ch.quantum
		} else {
			quantum = weakerQuantum(quantum, ch.quantum)
		}
		priority := 1
		if c.source == string(model.CertUploaded) {
			priority = 2
		}
		served = append(served, &crCandidate{cert: c, priority: priority, notBefore: ch.notBefore, notAfter: ch.notAfter})
	}
	sum.Quantum = quantum
	verdicts, names := judgeCertGroups(crCertGroups(served), now)
	counts["names"] = uint64(names[CryptoOK] + names[CryptoWarn] + names[CryptoBad])
	counts["names_expired"] = uint64(names[CryptoBad])
	counts["names_expiring"] = uint64(names[CryptoWarn])
	if unservable+unparsable > 0 {
		counts["not_served"] = uint64(unservable + unparsable)
	}
	for k, v := range counts {
		if v == 0 {
			delete(counts, k)
		}
	}
	sum.Counts = counts
	var reasons []string
	if n := names[CryptoBad]; n > 0 {
		sum.Status = CryptoBad
		reasons = append(reasons, fmt.Sprintf("%d names have no certificate valid now: edges serve an expired (or not yet valid) one as a last resort (cert_expired)", n))
	}
	if n := names[CryptoWarn]; n > 0 {
		sum.Status = worst(sum.Status, CryptoWarn)
		reasons = append(reasons, fmt.Sprintf("the coverage of %d names ends within the edges' expiry lead (cert_expiring): renew or replace their certificates", n))
	}
	if n := counts["issuance_failing"]; n > 0 {
		sum.Status = worst(sum.Status, CryptoWarn)
		reasons = append(reasons, fmt.Sprintf("the issuance of %d managed certificates failed %d or more times in a row (GET /api/v1/config/status)", n, warnAttempts))
	}
	if n := unservable + unparsable; n > 0 {
		sum.Status = worst(sum.Status, CryptoWarn)
		reasons = append(reasons, fmt.Sprintf("%d published certificates are skipped by the edges (a leaf that does not parse, without DNS names or with more than %d): load_warnings", n, maxCryptoCertSANs))
	}
	if len(reasons) == 0 {
		if len(served) == 0 {
			reasons = append(reasons, "no certificate is served")
		} else {
			reasons = append(reasons, fmt.Sprintf("every one of %d names has a valid certificate beyond the edges' expiry lead", names[CryptoOK]))
		}
	}
	sum.Reason = strings.Join(reasons, "; ")
	b.add(sum)

	// Groups by leaf key and issuer, by name; past the bound they fold
	// into zone_certificates:other.
	gnames := slices.Sorted(maps.Keys(groups))
	var other *groupAcc
	for i, gname := range gnames {
		ga := groups[gname]
		if i >= maxCryptoCertGroups {
			if other == nil {
				other = &groupAcc{item: CryptoItem{Section: "zone_certificates", Name: "zone_certificates:other", Group: "zone_certificates",
					Algorithm: "various", UsedFor: "zone certificates of further key types and issuers", Status: CryptoOK, Quantum: ga.item.Quantum}}
			}
			other.count += ga.count
			other.bad += ga.bad
			other.warn += ga.warn
			other.item.Quantum = weakerQuantum(other.item.Quantum, ga.item.Quantum)
			continue
		}
		b.add(finishCertGroup(ga.item, ga.count, ga.bad, ga.warn))
	}
	if other != nil {
		b.add(finishCertGroup(other.item, other.count, other.bad, other.warn))
	}

	// The soonest certificates among those that end a name's coverage.
	vs := slices.Collect(maps.Values(verdicts))
	slices.SortFunc(vs, func(x, y *crCertVerdict) int {
		if c := x.cand.notAfter.Compare(y.cand.notAfter); c != 0 {
			return c
		}
		return strings.Compare(x.cert.id, y.cert.id)
	})
	for i, v := range vs {
		if i == maxCryptoSoonest {
			break
		}
		b.add(b.soonestCert(v))
	}
}

// finishCertGroup completes a zone certificate group row.
func finishCertGroup(it CryptoItem, count, bad, warn int) CryptoItem {
	it.Count, it.keys = count, count
	var reasons []string
	switch {
	case bad > 0:
		it.Status = CryptoBad
		reasons = append(reasons, fmt.Sprintf("%d of them have keys below current minimums (RSA under 2048 bits)", bad))
	case warn > 0:
		it.Status = CryptoWarn
		reasons = append(reasons, fmt.Sprintf("%d of them have a leaf that does not parse or a key type the report does not classify", warn))
	}
	reasons = append(reasons, fmt.Sprintf("%d published certificates", count))
	it.Reason = strings.Join(reasons, "; ")
	return it
}

// soonestCert is the row of a certificate that ends a name's coverage.
func (b *cryptoBuilder) soonestCert(v *crCertVerdict) CryptoItem {
	c, ch, now := v.cert, v.cert.chain, b.src.now
	issuer := c.source
	if c.source == string(model.CertManaged) && c.issuer != "" {
		issuer += "/" + c.issuer
	}
	first := ""
	if len(c.hostnames) > 0 {
		first = crListName(c.hostnames[0])
	}
	if n := len(c.hostnames) - 1; n > 0 {
		first += fmt.Sprintf(" (+%d more)", n)
	}
	it := CryptoItem{
		Section: "zone_certificates", Name: "zone_certificate:" + c.id, Group: "zone_certificates",
		Algorithm: ch.leaf.alg, Params: ch.leaf.params, Fingerprint: ch.fingerprint, FingerprintOf: FingerprintOfCertificate,
		UsedFor: fmt.Sprintf("zone %s: %s, %s", b.src.store.zones[c.zoneID], first, issuer),
		Quantum: ch.quantum, Status: v.status,
	}
	b.expiry(&it, ch.notAfter)
	names := v.names
	slices.Sort(names)
	names = slices.Compact(names)
	shown := make([]string, 0, 3)
	for _, n := range names[:min(len(names), 3)] {
		shown = append(shown, crListName(n))
	}
	list := strings.Join(shown, ", ")
	if len(names) > 3 {
		list += fmt.Sprintf(" and %d more", len(names)-3)
	}
	date := ch.notAfter.UTC().Format(time.DateOnly)
	switch v.status {
	case CryptoBad:
		if now.Before(ch.notBefore) {
			it.Reason = fmt.Sprintf("no certificate of %s is valid now: edges serve this one, valid from %s, as a last resort (cert_expired)", list, ch.notBefore.UTC().Format(time.DateOnly))
		} else {
			it.Reason = fmt.Sprintf("no certificate of %s is valid now: edges serve this one, which expired on %s, as a last resort (cert_expired)", list, date)
		}
	case CryptoWarn:
		it.Reason = fmt.Sprintf("the coverage of %s ends on %s, within the edges' lead of %d days (cert_expiring): renew or replace it", list, date, int(v.lead/(24*time.Hour)))
	default:
		it.Reason = fmt.Sprintf("ends the coverage of %s in %d days", list, daysLeft(ch.notAfter, now))
	}
	if ch.sigNote != "" {
		it.Reason += "; " + ch.sigNote
	}
	return it
}

// crListName clips a certificate name for a reason or used_for: names are
// operator input of up to 253 bytes, and three of them would crowd the
// rest of a reason out of its 512 bytes.
func crListName(n string) string {
	const maxName = 64
	if len(n) <= maxName {
		return n
	}
	return truncate(n, maxName-3) + "..."
}

// ---- edge identity, admin tokens, audit log ---------------------------------------------

func (b *cryptoBuilder) edgeIdentity() {
	if !b.src.live.Fleet {
		return
	}
	f, now := b.src.store, b.src.now
	valid, expired, none, activeExpired := 0, 0, 0, 0
	for _, n := range f.nodes {
		switch {
		case !n.hasToken:
			none++
		case now.Before(n.tokenUntil):
			valid++
		default:
			expired++
			if n.state != string(model.NodeDisabled) {
				activeExpired++
			}
		}
	}
	it := CryptoItem{
		Section: "edge_identity", Name: "node_tokens", Algorithm: "SHA-256 digest of a 256-bit bearer token",
		Params:  fmt.Sprintf("lifetime %s, rotation grace %s", b.src.nodeTokenTTL, b.src.rotateGrace),
		UsedFor: "each enrolled edge authenticates with its own token; only its digest is stored, the token is never shown again",
		Count:   len(f.nodes), Counts: map[string]uint64{"valid": uint64(valid), "expired": uint64(expired), "none": uint64(none)},
		Quantum: QuantumSymmetric, Status: CryptoOK, Reason: fmt.Sprintf("%d enrolled nodes", len(f.nodes)),
	}
	if activeExpired > 0 {
		it.Status = CryptoWarn
		it.Reason = fmt.Sprintf("%d nodes that are not disabled hold an expired token: they cannot poll until re-enrolled", activeExpired)
	}
	b.add(it)
	usable, exp, usedUp := 0, 0, 0
	for _, j := range f.joinTokens {
		switch {
		case !now.Before(j.expires):
			exp++
		case j.uses >= j.maxUses:
			usedUp++
		default:
			usable++
		}
	}
	b.add(CryptoItem{
		Section: "edge_identity", Name: "join_tokens", Algorithm: "SHA-256 digest of a 256-bit secret",
		UsedFor: "enrolling new edges (shown once at creation)", Count: len(f.joinTokens),
		Counts:  map[string]uint64{"usable": uint64(usable), "expired": uint64(exp), "used_up": uint64(usedUp)},
		Quantum: QuantumSymmetric, Status: CryptoOK, Reason: fmt.Sprintf("%d of %d join tokens can still enroll an edge", usable, len(f.joinTokens)),
	})
	if b.src.crypto.Known {
		it := CryptoItem{Section: "edge_identity", Name: "shared_edge_token", Algorithm: "SHA-256 digest (in memory)",
			UsedFor: "-edge-token-file: any edge presenting it may poll under an edge ID that is not an enrolled node's",
			Quantum: QuantumSymmetric, Status: CryptoOK, Reason: "not set: only enrolled nodes may poll"}
		if b.src.crypto.SharedEdgeToken {
			it.Status = CryptoWarn
			it.Reason = "set: one token for many edges cannot be revoked per edge; enroll edges with join tokens and remove -edge-token-file"
		}
		b.add(it)
	}
}

func (b *cryptoBuilder) adminTokens() {
	if !b.src.live.Fleet {
		return
	}
	t := b.src.live.AdminTokens
	if t == nil {
		b.note("the admin token inventory was not given: admin_tokens omitted")
		return
	}
	counts := map[string]uint64{}
	total := 0
	for role, n := range t.ByRole {
		counts[role] = uint64(n)
		total += n
	}
	it := CryptoItem{Section: "admin_tokens", Name: "admin_tokens", Algorithm: "SHA-256 digest of the bearer token",
		UsedFor: "REST API (/api/v1)", Count: total, Counts: counts, Quantum: QuantumSymmetric, Status: CryptoOK}
	var reasons []string
	if t.Legacy > 0 {
		it.Status = CryptoWarn
		reasons = append(reasons, fmt.Sprintf("%d legacy tokens: their file (or the in-memory token list) holds the token itself; v2 files hold only its SHA-256 (platform token new)", t.Legacy))
	}
	if t.Expired > 0 {
		it.Status = CryptoWarn
		reasons = append(reasons, fmt.Sprintf("%d tokens have expired: remove them from their file", t.Expired))
	}
	if t.ExpiringSoon > 0 {
		it.Status = CryptoWarn
		reasons = append(reasons, fmt.Sprintf("%d tokens expire within %d days: issue new ones", t.ExpiringSoon, int(AdminTokenExpiryWarning/(24*time.Hour))))
	}
	if len(reasons) == 0 {
		reasons = append(reasons, fmt.Sprintf("%d tokens, held as SHA-256 digests", total))
	}
	it.Reason = strings.Join(reasons, "; ")
	b.add(it)
}

func (b *cryptoBuilder) auditLog() {
	if !b.src.crypto.Known {
		return
	}
	if b.src.crypto.AuditLog == "" {
		b.note("no audit log is configured: audit_log omitted")
		return
	}
	used := "tamper evidence of API changes; anchor the last hash elsewhere and check with platform audit verify"
	if p := b.path(b.src.crypto.AuditLog); p != "" {
		used += " (" + p + ")"
	}
	b.add(CryptoItem{Section: "audit_log", Name: "audit_log", Algorithm: "SHA-256 hash chain (unkeyed)", UsedFor: used,
		Quantum: QuantumSymmetric, Status: CryptoOK,
		Reason: "unkeyed: whoever can write the file can rewrite the whole chain; it shows tampering only against a last hash kept elsewhere"})
}

// ---- tunnels, access, platform secret ------------------------------------------------

func (b *cryptoBuilder) tunnels() {
	f, now := b.src.store, b.src.now
	if len(f.tunnels) == 0 {
		b.add(CryptoItem{Section: "tunnels", Name: "tunnel_auth", Algorithm: "SHA-256 digest of a 256-bit secret",
			UsedFor: "tunnel connectors authenticate to the edges", Quantum: QuantumSymmetric, Status: CryptoOK,
			Reason: "no tunnels"})
		return
	}
	modes := map[string]uint64{}
	keys := map[string]int{}
	inGrace := 0
	var graceEnd time.Time
	for _, t := range f.tunnels {
		mode := t.auth
		if mode == "" {
			mode = "secret"
		}
		modes[mode]++
		for _, alg := range t.keyAlgs {
			keys[alg]++
		}
		if !t.graceUntil.IsZero() && now.Before(t.graceUntil) {
			inGrace++
			if graceEnd.IsZero() || t.graceUntil.Before(graceEnd) {
				graceEnd = t.graceUntil
			}
		}
	}
	it := CryptoItem{Section: "tunnels", Name: "tunnel_auth", Algorithm: "SHA-256 digest of a 256-bit secret",
		UsedFor: "tunnel connectors authenticate to the edges", Count: len(f.tunnels), Counts: modes,
		Quantum: QuantumSymmetric, Status: CryptoOK,
		Reason: "connectors present a secret; only its SHA-256 is stored and published"}
	switch n := modes["key"] + modes["secret_or_key"]; {
	case modes["key"] == uint64(len(f.tunnels)):
		it.Algorithm = "public keys"
		it.Quantum = ""
		it.Reason = "connectors sign with registered keys; no tunnel has a secret"
	case n > 0:
		it.Reason += fmt.Sprintf("; %d tunnels accept connector keys, %d of them nothing else", n, modes["key"])
	}
	b.add(it)
	for _, alg := range slices.Sorted(maps.Keys(keys)) {
		name, params, q, ok := signingAlg(alg)
		k := CryptoItem{Section: "tunnels", Name: "tunnel_keys:" + alg, Group: "tunnel_auth", Algorithm: name, Params: params,
			UsedFor: "connector keys registered on tunnels", Count: keys[alg], Quantum: q, Status: CryptoOK, keys: keys[alg],
			Reason: "post-quantum"}
		switch {
		case !ok:
			k.Status, k.Reason = CryptoWarn, "an algorithm the report does not classify"
		case q == QuantumClassical:
			k.Reason = "not post-quantum"
		}
		b.add(k)
	}
	if inGrace > 0 {
		g := CryptoItem{Section: "tunnels", Name: "tunnel_secret_grace", Group: "tunnel_auth", Algorithm: "SHA-256 digest of a 256-bit secret",
			UsedFor: "previous tunnel secrets still accepted after a rotation", Count: inGrace, Quantum: QuantumSymmetric, Status: CryptoOK,
			Reason: fmt.Sprintf("%d tunnels still accept their previous secret; the first grace ends on %s", inGrace, graceEnd.UTC().Format(time.RFC3339))}
		b.expiry(&g, graceEnd)
		b.add(g)
	}
}

func (b *cryptoBuilder) access() {
	a, now := b.src.store.access, b.src.now
	if n := sumValues(a.jwtKeys); n > 0 {
		counts := map[string]uint64{}
		for k, v := range a.jwtKeys {
			counts[k] = uint64(v)
		}
		b.add(CryptoItem{Section: "access", Name: "access_jwt_keys", Algorithm: "JWS signature keys",
			Params:  fmt.Sprintf("%d validators in %d zones", a.validators, a.jwtZones),
			UsedFor: "zone access validators verify tokens with these public keys", Count: n, Counts: counts,
			Quantum: QuantumClassical, Status: CryptoOK, keys: n,
			Reason: "not post-quantum: no post-quantum JOSE algorithm is registered yet"})
	}
	if len(b.src.store.serviceTokens) > 0 {
		active, expired := 0, 0
		for _, t := range b.src.store.serviceTokens {
			if t.expires != nil && !now.Before(*t.expires) {
				expired++
			} else {
				active++
			}
		}
		b.add(CryptoItem{Section: "access", Name: "service_tokens", Algorithm: "SHA-256 digest of a 256-bit secret",
			UsedFor: "machine clients of zone access (client ID and secret)", Count: active + expired,
			Counts:  map[string]uint64{"active": uint64(active), "expired": uint64(expired)},
			Quantum: QuantumSymmetric, Status: CryptoOK, Reason: fmt.Sprintf("%d active; only their digests are stored and published", active)})
	}
	if n := len(a.cas) + a.casUnparsable; n > 0 {
		it := CryptoItem{Section: "access", Name: "access_client_cas", Algorithm: "X.509 CA certificates",
			Params:  fmt.Sprintf("in %d zones", a.caZones),
			UsedFor: "zones that verify client certificates against their own CA bundle", Count: len(a.cas),
			Status: CryptoOK, keys: len(a.cas)}
		q, algs := "", map[string]uint64{}
		for i, k := range a.cas {
			algs[k.token]++
			if i == 0 {
				q = k.quantum
			} else {
				q = weakerQuantum(q, k.quantum)
			}
			if k.status != "" && k.status != CryptoOK {
				it.Status = worst(it.Status, k.status)
			}
		}
		it.Quantum, it.Counts = q, algs
		it.Reason = "keys of the client CAs"
		if a.casUnparsable > 0 {
			it.Status = worst(it.Status, CryptoWarn)
			it.Reason += fmt.Sprintf("; %d bundles do not parse", a.casUnparsable)
		}
		b.add(it)
	}
}

func sumValues(m map[string]int) int {
	n := 0
	for _, v := range m {
		n += v
	}
	return n
}

func (b *cryptoBuilder) platformSecret() {
	s := b.src.store.secret
	it := CryptoItem{Section: "platform_secret", Name: "platform_secret", Algorithm: "HMAC-SHA256", Params: "256-bit key",
		UsedFor: "derives each zone's challenge-clearance key; never leaves the control plane", Quantum: QuantumSymmetric, Status: CryptoOK}
	if s == nil {
		it.Reason = "not created yet: the first start creates it"
		b.add(it)
		return
	}
	since := s.since
	it.CreatedAt = since.UTC()
	it.Reason = fmt.Sprintf("current secret since %s (%d days)", since.UTC().Format(time.DateOnly), max(0, int(b.src.now.Sub(since)/(24*time.Hour))))
	b.add(it)
	b.secretRotation()
}

// secretRotation adds the item of a platform secret rotation in progress, of
// one this build cannot use, or of a retired secret whose key edges still
// accept. It is warn when config/status raises the alarm for it.
func (b *cryptoBuilder) secretRotation() {
	it := CryptoItem{Section: "platform_secret", Name: "platform_secret_rotation", Group: "platform_secret", Algorithm: "HMAC-SHA256", Params: "256-bit key",
		UsedFor: "rotation of the platform secret: count is the number of secrets whose keys edges accept", Quantum: QuantumSymmetric, Status: CryptoOK}
	const unusable = "configs carry the current secret's keys only and the rotation does not advance"
	var reasons []string
	inProgress := func(phase string, started, since time.Time) {
		it.Count, it.CreatedAt = 2, started.UTC()
		reasons = append(reasons, fmt.Sprintf("phase %s since %s", phase, since.UTC().Format(time.RFC3339)))
	}
	retires := func(at time.Time) {
		b.expiry(&it, at)
		reasons = append(reasons, "the previous secret retires at "+at.UTC().Format(time.RFC3339))
	}
	if st := b.src.secretStatus; st != nil {
		if st.Unreadable != "" {
			it.Status = CryptoWarn
			reasons = append(reasons, "this build cannot use the stored rotation ("+st.Unreadable+"): "+unusable)
		}
		if r := st.Rotation; r != nil {
			inProgress(r.Phase, r.StartedAt, r.PhaseSince)
			if r.Stalled {
				it.Status = CryptoWarn
				reasons = append(reasons, "stalled")
			}
			if r.NextPhaseDue != nil {
				retires(*r.NextPhaseDue)
			}
			if r.WaitingFor != "" {
				reasons = append(reasons, "waiting for "+r.WaitingFor)
			}
		}
		if st.PreviousKeyAcceptedBy != "" {
			if st.previousKeyOverdue(b.src.now) {
				it.Status = CryptoWarn
			}
			reasons = append(reasons, fmt.Sprintf("the secret retired at %s is still accepted by %s",
				st.lastCompleted().CompletedAt.UTC().Format(time.RFC3339), st.PreviousKeyAcceptedBy))
		}
	} else if r := b.src.store.secret.rotation; r != nil {
		if r.Format == secretRotationFormat && (r.Phase == rotationPhaseAccept || r.Phase == rotationPhaseSign) {
			inProgress(r.Phase, r.StartedAt, r.PhaseSince)
			if !r.RetireAt.IsZero() {
				retires(r.RetireAt)
			}
			reasons = append(reasons, "as stored: GET /api/v1/platform_secret/rotation on the running control plane says what it waits for")
		} else {
			it.Status = CryptoWarn
			reasons = append(reasons, "this build cannot use the stored rotation: "+unusable)
		}
	}
	if len(reasons) == 0 {
		return
	}
	it.Reason = strings.Join(reasons, "; ")
	b.add(it)
}

// ---- key exchange ----------------------------------------------------------------

func (b *cryptoBuilder) keyExchange() {
	k := b.src.live.Kex
	if k == nil {
		b.note("no key-exchange monitor: kex_self_test and the handshake counts omitted")
	} else {
		b.add(b.selfTestItem(k.SelfTest))
	}
	if l := b.src.crypto.Listener; b.src.crypto.Known && l != nil && len(l.Chain) > 0 {
		b.add(b.kexListener(l, k))
	}
	if k == nil {
		return
	}
	for _, p := range k.Paths {
		b.add(kexPathItem(p))
	}
}

func (b *cryptoBuilder) selfTestItem(st CryptoSelfTest) CryptoItem {
	it := CryptoItem{Section: "key_exchange", Name: "kex_self_test", Algorithm: "TLS 1.3 key exchange self-test",
		UsedFor: "the TLS defaults of this process"}
	if b.src.source == CryptoSourceOffline {
		it.Section = "report_process"
		it.UsedFor = offlineProcessPrefix + it.UsedFor
	}
	switch {
	case !st.Ran:
		it.Status, it.Reason = CryptoWarn, "the self-test did not run"
	case st.OK:
		it.Quantum, it.Status = QuantumHybrid, CryptoOK
		it.Reason = "a handshake with the default settings negotiates a post-quantum hybrid group"
	case st.DefaultsClassical:
		it.Quantum, it.Status = QuantumClassical, CryptoWarn
		it.Reason = "the defaults negotiate a classical group (GODEBUG tlsmlkem=0?): links left at prefer are not post-quantum; require links keep the hybrid"
	default:
		it.Status = CryptoBad
		it.Reason = "the self-test failed: " + st.Error
	}
	return it
}

func (b *cryptoBuilder) kexListener(l *CryptoListener, k *CryptoKex) CryptoItem {
	mode := l.Kex
	if mode == "" {
		mode = "prefer"
	}
	it := CryptoItem{Section: "key_exchange", Name: "kex_listener", Algorithm: "TLS key exchange", Params: "-kex " + mode,
		UsedFor: "API listener (" + l.Addr + ")", Status: CryptoOK}
	switch {
	case mode == "require":
		it.Quantum = QuantumHybrid
		it.Reason = "TLS 1.3 with a post-quantum hybrid group only: clients without one are refused at the handshake"
	case b.src.source == CryptoSourceOffline:
		// prefer follows the TLS defaults of the service's process (its
		// GODEBUG), which an offline report does not see: the self-test
		// here is the report process's own (section report_process).
		it.Reason = "a post-quantum hybrid group is offered first when the service's TLS defaults include one (GODEBUG tlsmlkem): " +
			"an offline report cannot see the service's environment, so it does not say which group this listener negotiates; " +
			"GET /api/v1/crypto does (kex_self_test in section report_process is this report process's)"
	case k != nil && k.SelfTest.Ran && k.SelfTest.OK:
		it.Quantum = QuantumHybrid
		it.Reason = "a post-quantum hybrid group is offered first; clients without one fall back to a classical group (not post-quantum)"
	case k != nil && k.SelfTest.DefaultsClassical:
		it.Quantum, it.Status = QuantumClassical, CryptoWarn
		it.Reason = "the defaults negotiate a classical group: prefer is not post-quantum here; -kex require keeps the hybrid"
	default:
		it.Status = CryptoWarn
		it.Reason = "the key-exchange self-test did not pass: whether prefer negotiates a hybrid group is not known"
	}
	return it
}

// The tlskex labels of classical groups.
var classicalKexLabels = []string{"X25519", "P256", "P384", "P521", "tls12"}

func kexPathItem(p CryptoKexPath) CryptoItem {
	used := map[string]string{
		"control_server": "API listener: edges and admin clients",
		"acme":           "control plane to the ACME CA",
	}[p.Path]
	if used == "" {
		used = "TLS links of path " + p.Path
	}
	it := CryptoItem{Section: "key_exchange", Name: "kex:" + p.Path, Algorithm: "TLS key exchange", UsedFor: used,
		Count: int(min(p.Total, 1<<31-1)), Counts: maps.Clone(p.Counts), Status: CryptoOK, keys: 1}
	if p.Total > 0 {
		it.Params = fmt.Sprintf("%.1f%% hybrid", 100*float64(p.Hybrid)/float64(p.Total))
	}
	var labels []string
	for _, l := range classicalKexLabels {
		if p.Counts[l] > 0 {
			labels = append(labels, l)
		}
	}
	parts := []string{fmt.Sprintf("%d of %d connections used a post-quantum hybrid", p.Hybrid, p.Total)}
	switch {
	case p.Classical > 0:
		it.Quantum = QuantumClassical
		parts = append(parts, fmt.Sprintf("%d were not post-quantum (%s: peers without a hybrid group, or a TLS-terminating proxy)", p.Classical, strings.Join(labels, ", ")))
	case p.Other > 0:
		it.Quantum = ""
	case p.Hybrid > 0 && p.Plaintext == 0:
		it.Quantum = QuantumHybrid
	}
	if p.Other > 0 {
		parts = append(parts, fmt.Sprintf("%d used a group outside tlskex's list (for example MLKEM1024, post-quantum) or an unknown one", p.Other))
	}
	if p.Plaintext > 0 {
		parts = append(parts, fmt.Sprintf("%d had no TLS at all", p.Plaintext))
		if p.Path == "acme" {
			it.Status = CryptoWarn
			parts = append(parts, "the ACME directory is plain http://")
		}
	}
	it.Reason = strings.Join(parts, "; ")
	return it
}

// ---- edges -----------------------------------------------------------------------

// crEdgeAlarm is one row of the edge alarm table.
type crEdgeAlarm struct {
	name    string // alarm name, or prefix ending in ':' (folded)
	status  string
	quantum string // "alg": the alarm's algorithm's class
	meaning string
}

// cryptoEdgeAlarms is the edge alarm table, in report order: the alarms of
// internal/edge (names mirrored; TestCryptoMirrorsEdgeConstants keeps them
// equal) that concern keys, signatures, key exchange, certificates and
// credentials sent in clear text.
// sig_alg_* rows are per registered algorithm (<prefix><alg>; any other
// suffix folds into <prefix>other); the others with a ':' fold every
// suffix into one row.
var cryptoEdgeAlarms = []crEdgeAlarm{
	{"sig_alg_requirable:", CryptoOK, "alg", "the edges can require this algorithm now (-require-sig-alg); until then it protects nothing on them"},
	{"sig_alg_unsigned:", CryptoWarn, "alg", "the edges trust this algorithm but their live or last-known-good config carries no valid signature of it: do not require it yet"},
	{"unsigned_config", CryptoWarn, "", "the edges trust no key: they accept any config their control link serves"},
	{"lkg_untrusted", CryptoBad, "", "the last-known-good config fails the edges' trust policy: a restart serves nothing until a verified config arrives"},
	{"lkg_corrupt", CryptoBad, "", "the last-known-good file cannot be read back intact"},
	{"pq_unavailable", CryptoWarn, QuantumClassical, "the edges' key-exchange self-test failed: their links left at the defaults are not post-quantum"},
	{"control_link_classical", CryptoWarn, QuantumClassical, "the edges' last handshake with the control plane was not post-quantum"},
	{"control_link_plaintext", CryptoBad, "", "the edges reach the control plane over plain http://"},
	{"admin_plaintext", CryptoBad, "", "the edges' admin listener serves plain HTTP on a non-loopback address (no admin TLS, not acknowledged): " +
		"the edge admin token and status cross the network in clear text"},
	{"control_kex_refused", CryptoBad, "", "the edges' control link fails the require handshake"},
	{"tunnel_kex_classical:", CryptoWarn, QuantumClassical, "tunnel connections that were not post-quantum"},
	{"cert_expired:", CryptoBad, "", "a name has no certificate valid now: the edges serve one outside its validity as a last resort"},
	{"cert_expiring:", CryptoWarn, "", "a name's certificate coverage ends within the edges' expiry lead"},
}

// cryptoEdgeAlarmNames returns the alarm names and prefixes of the table.
func cryptoEdgeAlarmNames() []string {
	out := make([]string, len(cryptoEdgeAlarms))
	for i, a := range cryptoEdgeAlarms {
		out[i] = a.name
	}
	return out
}

func (b *cryptoBuilder) edges() {
	if !b.src.haveEdges {
		return
	}
	nodes := map[string]string{}
	for _, n := range b.src.store.nodes {
		nodes[n.id] = n.state
	}
	var live []configsync.EdgeState
	var silent []string
	known := map[string]bool{}
	for _, e := range b.src.edges {
		known[e.EdgeID] = true
		if e.Live {
			live = append(live, e)
			continue
		}
		// A disabled node is expected to be silent; a deleted node's ID
		// stays known to the Hub until the control plane restarts.
		state, isNode := nodes[e.EdgeID]
		if state == string(model.NodeDisabled) || (!isNode && strings.HasPrefix(e.EdgeID, model.PrefixNode+"_")) {
			continue
		}
		silent = append(silent, e.EdgeID)
	}
	// The Hub knows an edge from its first report since the control plane
	// started. An enrolled node that had its time and sent none is not live
	// either; before that it may still be on its way. Its ID is only for
	// roles that may list nodes, so the item gives the number.
	waiting, unheard := false, 0
	if started := b.src.started; !started.IsZero() {
		waiting = b.src.now.Before(started.Add(b.src.reportWindow))
		for _, n := range b.src.store.nodes {
			from := started
			if n.created.After(from) {
				from = n.created
			}
			if n.state != string(model.NodeDisabled) && !known[n.id] && !b.src.now.Before(from.Add(b.src.reportWindow)) {
				unheard++
			}
		}
	}
	it := CryptoItem{Section: "edges", Name: "edges", UsedFor: "the edges' reports (Status.Alarms)", Count: len(live),
		Counts: map[string]uint64{"live": uint64(len(live)), "not_live": uint64(len(silent) + unheard)}, Status: CryptoOK,
		Reason: "edges do not report which algorithms they require: an edge that requires an algorithm raises no sig_alg alarm for it"}
	if unheard > 0 {
		it.Status = CryptoWarn
		it.Reason = fmt.Sprintf("%d enrolled nodes have not reported since the control plane started (GET /api/v1/nodes shows them without observed); ", unheard) + it.Reason
	}
	if len(silent) > 0 {
		it.Status = CryptoWarn
		it.Reason = fmt.Sprintf("%d edges stopped reporting (%s): an edge whose control link fails the require handshake (control_kex_refused, "+
			"-control-kex require with a failed self-test) or that is down appears only as not live; ", len(silent), firstIDs(silent)) + it.Reason
	}
	if waiting {
		it.Reason = "edges that have not reported since the control plane started are missing; " + it.Reason
		b.note("the control plane started at %s: until %s edges that have not reported since then are missing from section edges, and so are their alarms",
			b.src.started.UTC().Format(time.RFC3339), b.src.started.Add(b.src.reportWindow).UTC().Format(time.RFC3339))
	}
	b.add(it)

	type acc struct {
		ids   []string
		count int
	}
	rows := map[string]*acc{}
	for _, e := range live {
		seen := map[string]bool{}
		for _, a := range e.Alarms {
			row := crAlarmRow(a)
			if row == "" || seen[row] {
				continue
			}
			seen[row] = true
			r := rows[row]
			if r == nil {
				r = &acc{}
				rows[row] = r
			}
			r.count++
			if len(r.ids) < maxCryptoEdgeIDs {
				r.ids = append(r.ids, e.EdgeID)
			}
		}
	}
	for _, a := range cryptoEdgeAlarms {
		var names []string
		if strings.HasPrefix(a.name, "sig_alg_") {
			for _, alg := range append(slices.Clone(signingAlgs), "other") {
				names = append(names, a.name+alg)
			}
		} else {
			names = []string{strings.TrimSuffix(a.name, ":")}
		}
		for _, row := range names {
			r := rows[row]
			if r == nil {
				continue
			}
			it := CryptoItem{Section: "edges", Name: "edge_alarm:" + row, Group: "edges", UsedFor: a.meaning, Count: r.count,
				Status: a.status, Quantum: a.quantum}
			if a.quantum == "alg" {
				_, _, it.Quantum, _ = signingAlg(strings.TrimPrefix(row, a.name))
			}
			it.Reason = fmt.Sprintf("reported by %d of %d live edges: %s", r.count, len(live), strings.Join(r.ids, ", "))
			if r.count > len(r.ids) {
				it.Reason += " (first 5)"
			}
			b.add(it)
		}
	}
}

// crAlarmRow returns the report row an edge alarm counts in, or "" when
// the report does not count it.
func crAlarmRow(alarm string) string {
	for _, a := range cryptoEdgeAlarms {
		if !strings.HasSuffix(a.name, ":") {
			if alarm == a.name {
				return a.name
			}
			continue
		}
		suffix, ok := strings.CutPrefix(alarm, a.name)
		if !ok {
			continue
		}
		if strings.HasPrefix(a.name, "sig_alg_") {
			if !slices.Contains(signingAlgs, suffix) {
				suffix = "other"
			}
			return a.name + suffix
		}
		return strings.TrimSuffix(a.name, ":")
	}
	return ""
}

// firstIDs lists the first maxCryptoEdgeIDs ids.
func firstIDs(ids []string) string {
	s := strings.Join(ids[:min(len(ids), maxCryptoEdgeIDs)], ", ")
	if len(ids) > maxCryptoEdgeIDs {
		s += fmt.Sprintf(" and %d more", len(ids)-maxCryptoEdgeIDs)
	}
	return s
}
