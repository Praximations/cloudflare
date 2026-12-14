package edgeconfig

import (
	"crypto"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
)

// algTestHMAC is a test-only second signature algorithm, registered for
// this package's tests (never in the non-test API): its "public key" is an
// HMAC-SHA256 key, so both sides hold the same secret. It exists to prove
// the multi-algorithm rules (AND across algorithms, namespaced key ids,
// what an older edge does with a new algorithm's signature) before a real
// second algorithm (ML-DSA) is registered.
const algTestHMAC = "test-hmac-sha256"

// testHMACKey is algTestHMAC's key type.
type testHMACKey []byte

func init() {
	algorithms[algTestHMAC] = algorithm{
		keyBytes: func(pub crypto.PublicKey) ([]byte, bool) {
			k, ok := pub.(testHMACKey)
			return k, ok && len(k) > 0
		},
		verify: func(pub crypto.PublicKey, msg, sig []byte) bool {
			k, ok := pub.(testHMACKey)
			return ok && len(k) > 0 && hmac.Equal(testHMAC(k, msg), sig)
		},
	}
}

func testHMAC(k testHMACKey, msg []byte) []byte {
	m := hmac.New(sha256.New, k)
	m.Write(msg)
	return m.Sum(nil)
}

// testHMACSigner signs with algTestHMAC. Alg and ID override what the
// signer reports (zero: the real ones), to test SignWith's checks.
type testHMACSigner struct {
	key     testHMACKey
	alg, id string
	err     error
}

func (s testHMACSigner) Alg() string {
	if s.alg != "" {
		return s.alg
	}
	return algTestHMAC
}

func (s testHMACSigner) KeyID() string {
	if s.id != "" {
		return s.id
	}
	id, _ := KeyIDFor(algTestHMAC, s.key)
	return id
}

func (s testHMACSigner) Public() crypto.PublicKey { return s.key }

func (s testHMACSigner) Sign(msg []byte) ([]byte, error) {
	if s.err != nil {
		return nil, s.err
	}
	return testHMAC(s.key, msg), nil
}

var errTestSigner = errors.New("test signer failed")
