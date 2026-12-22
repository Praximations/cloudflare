package certs

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"time"
)

// The fake CA's account key rollover: the keyChange endpoint (RFC 8555
// section 7.3.5), account lookups with onlyReturnExisting, and optional
// JWS signature checks (so that a request signed with a key the account
// no longer has is refused, as a real CA does).

// fakeRollover holds the rollover knobs and observations. Set and read
// them through fakeACME.locked.
type fakeRollover struct {
	// verifySigs checks every JWS signature against the account's key
	// (KID requests) or the embedded key (JWK requests).
	verifySigs bool
	// keyChange selects the key change's outcome: "" applies it; "refuse"
	// answers 400 malformed without applying it; "unavailable" answers 503
	// without applying it; "lost" applies it and answers 500 (a lost
	// response); "delayed" answers 500 and applies it only when
	// applyDelayed is called (a change the CA commits after the client
	// gave up).
	keyChange string
	// lookupFail makes account lookups (onlyReturnExisting) fail with 403
	// unauthorized.
	lookupFail bool
	// lookupDelay delays account lookups.
	lookupDelay time.Duration

	// Observations.
	keyChanges int // key change requests
	lookups    int // onlyReturnExisting requests
	badSigs    int // requests refused for their signature
	delayed    func()
}

// applyDelayed commits a key change held by keyChange "delayed".
func (f *fakeACME) applyDelayed() {
	f.locked(func(f *fakeACME) {
		if f.rollover.delayed != nil {
			f.rollover.delayed()
			f.rollover.delayed = nil
		}
	})
}

// jwkOf returns the JWK of account URL u, or "". Callers hold f.mu.
func (f *fakeACME) jwkOf(u string) string {
	for jwk, url := range f.accounts {
		if url == u {
			return jwk
		}
	}
	return ""
}

// lookupAccount answers newAccount with onlyReturnExisting.
func (f *fakeACME) lookupAccount(w http.ResponseWriter, jwk string) {
	f.mu.Lock()
	f.rollover.lookups++
	fail, delay := f.rollover.lookupFail, f.rollover.lookupDelay
	u, ok := f.accounts[jwk]
	f.mu.Unlock()
	if delay > 0 {
		time.Sleep(delay)
	}
	switch {
	case fail:
		problem(w, http.StatusForbidden, "unauthorized", "lookups refused", "")
	case ok:
		writeJSON(w, http.StatusOK, u, map[string]any{"status": "valid"})
	default:
		problem(w, http.StatusBadRequest, "accountDoesNotExist", "No account exists with the provided key", "")
	}
}

func (f *fakeACME) handleKeyChange(w http.ResponseWriter, r *http.Request) {
	hdr, payload, ok := readJWS(w, r)
	if !ok {
		return
	}
	var outerKID string
	_ = json.Unmarshal(hdr["kid"], &outerKID)
	var inner struct {
		Protected string `json:"protected"`
		Payload   string `json:"payload"`
		Signature string `json:"signature"`
	}
	if err := json.Unmarshal(payload, &inner); err != nil {
		problem(w, http.StatusBadRequest, "malformed", "inner JWS: "+err.Error(), "")
		return
	}
	ihdrJSON, err1 := base64.RawURLEncoding.DecodeString(inner.Protected)
	ipayload, err2 := base64.RawURLEncoding.DecodeString(inner.Payload)
	var ihdr map[string]json.RawMessage
	var req struct {
		Account string          `json:"account"`
		OldKey  json.RawMessage `json:"oldKey"`
	}
	if err1 != nil || err2 != nil || json.Unmarshal(ihdrJSON, &ihdr) != nil || json.Unmarshal(ipayload, &req) != nil {
		problem(w, http.StatusBadRequest, "malformed", "bad inner JWS", "")
		return
	}
	newJWK := string(ihdr["jwk"])
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rollover.keyChanges++
	if f.rollover.verifySigs {
		pub, err := parseJWK([]byte(newJWK))
		if err != nil || verifyJWS(inner.Protected, inner.Payload, inner.Signature, pub) != nil {
			f.rollover.badSigs++
			problem(w, http.StatusUnauthorized, "unauthorized", "inner JWS signature does not verify with the new key", "")
			return
		}
	}
	oldJWK := f.jwkOf(outerKID)
	if req.Account != outerKID || oldJWK == "" || oldJWK != string(req.OldKey) {
		problem(w, http.StatusBadRequest, "malformed", "account or oldKey does not match", "")
		return
	}
	if u, exists := f.accounts[newJWK]; exists {
		problem(w, http.StatusConflict, "malformed", "the new key is bound to "+u, "")
		return
	}
	apply := func() {
		delete(f.accounts, oldJWK)
		f.accounts[newJWK] = outerKID
	}
	switch f.rollover.keyChange {
	case "refuse":
		problem(w, http.StatusBadRequest, "malformed", "key change refused", "")
	case "unavailable":
		problem(w, http.StatusServiceUnavailable, "serverInternal", "try again later", "")
	case "lost":
		apply()
		problem(w, http.StatusInternalServerError, "serverInternal", "the response was lost", "")
	case "delayed":
		f.rollover.delayed = apply
		problem(w, http.StatusInternalServerError, "serverInternal", "still processing", "")
	default:
		apply()
		writeJSON(w, http.StatusOK, "", map[string]any{"status": "valid"})
	}
}

// badSignature reports whether verifySigs is on and the JWS body does not
// verify with the key of account kid (or, without kid, its embedded JWK).
// Callers hold f.mu.
func (f *fakeACME) badSignature(body []byte, kid string) bool {
	if !f.rollover.verifySigs {
		return false
	}
	var msg struct {
		Protected string `json:"protected"`
		Payload   string `json:"payload"`
		Signature string `json:"signature"`
	}
	if json.Unmarshal(body, &msg) != nil {
		return false // readJWS answers it
	}
	var jwk []byte
	if kid != "" {
		jwk = []byte(f.jwkOf(kid))
	} else {
		raw, err := base64.RawURLEncoding.DecodeString(msg.Protected)
		var hdr struct {
			JWK json.RawMessage `json:"jwk"`
		}
		if err != nil || json.Unmarshal(raw, &hdr) != nil {
			return false
		}
		jwk = hdr.JWK
	}
	pub, err := parseJWK(jwk)
	if err == nil {
		err = verifyJWS(msg.Protected, msg.Payload, msg.Signature, pub)
	}
	if err != nil {
		f.rollover.badSigs++
		return true
	}
	return false
}

// parseJWK parses an EC or RSA public JWK.
func parseJWK(b []byte) (crypto.PublicKey, error) {
	var k struct {
		Kty, Crv, X, Y, N, E string
	}
	if err := json.Unmarshal(b, &k); err != nil {
		return nil, err
	}
	dec := func(s string) *big.Int {
		raw, _ := base64.RawURLEncoding.DecodeString(s)
		return new(big.Int).SetBytes(raw)
	}
	switch k.Kty {
	case "EC":
		var c elliptic.Curve
		switch k.Crv {
		case "P-256":
			c = elliptic.P256()
		case "P-384":
			c = elliptic.P384()
		case "P-521":
			c = elliptic.P521()
		default:
			return nil, errors.New("unknown curve")
		}
		return &ecdsa.PublicKey{Curve: c, X: dec(k.X), Y: dec(k.Y)}, nil
	case "RSA":
		return &rsa.PublicKey{N: dec(k.N), E: int(dec(k.E).Int64())}, nil
	}
	return nil, errors.New("unknown key type")
}

// verifyJWS checks a flattened JWS signature (ES256/384/512, RS256).
func verifyJWS(protected, payload, sig string, pub crypto.PublicKey) error {
	raw, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil {
		return err
	}
	input := []byte(protected + "." + payload)
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		size := (k.Curve.Params().BitSize + 7) / 8
		if len(raw) != 2*size {
			return errors.New("bad signature size")
		}
		var digest []byte
		switch size {
		case 32:
			d := sha256.Sum256(input)
			digest = d[:]
		case 48:
			d := sha512.Sum384(input)
			digest = d[:]
		default:
			d := sha512.Sum512(input)
			digest = d[:]
		}
		r, s := new(big.Int).SetBytes(raw[:size]), new(big.Int).SetBytes(raw[size:])
		if !ecdsa.Verify(k, digest, r, s) {
			return errors.New("bad signature")
		}
		return nil
	case *rsa.PublicKey:
		d := sha256.Sum256(input)
		return rsa.VerifyPKCS1v15(k, crypto.SHA256, d[:], raw)
	}
	return errors.New("unsupported key")
}
