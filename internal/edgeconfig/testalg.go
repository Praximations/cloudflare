package edgeconfig

import (
	"crypto"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"sync"
)

// AlgTestHMAC is a signature algorithm for TESTS ONLY, so that tests of
// other packages (the edge, the replay and end-to-end tests, the CLI) can
// prove the multi-algorithm rules with a second registered algorithm
// before a real one (ML-DSA) is registered. It is HMAC-SHA256 and its
// "public key" is the shared secret (TestHMACKey): it proves nothing about
// who signed. It is in the registry only after RegisterTestAlgorithm,
// which only test files call (TestRegisterTestAlgorithmOnlyInTests checks
// every non-test file of the module); and even then no trust file can
// name one of its keys (trust files hold PKIX public keys, which never
// parse to a TestHMACKey).
const AlgTestHMAC = "test-hmac-sha256"

// TestHMACKey is AlgTestHMAC's key, public and private alike (tests only).
type TestHMACKey []byte

var registerTestOnce sync.Once

// RegisterTestAlgorithm adds AlgTestHMAC to the verifier registry (tests
// only). It is idempotent. Call it from a test file's init function (or
// TestMain), before anything else of this package runs: the registry is
// read without a lock.
func RegisterTestAlgorithm() {
	registerTestOnce.Do(func() {
		algorithms[AlgTestHMAC] = algorithm{
			keyBytes: func(pub crypto.PublicKey) ([]byte, bool) {
				k, ok := pub.(TestHMACKey)
				return k, ok && len(k) > 0
			},
			verify: func(pub crypto.PublicKey, msg, sig []byte) bool {
				k, ok := pub.(TestHMACKey)
				return ok && len(k) > 0 && hmac.Equal(hmacTestSum(k, msg), sig)
			},
		}
	})
}

// hmacTestSum is AlgTestHMAC's signature of msg under k.
func hmacTestSum(k TestHMACKey, msg []byte) []byte {
	m := hmac.New(sha256.New, k)
	m.Write(msg)
	return m.Sum(nil)
}

// NewTestHMACSigner returns the Signer of key under AlgTestHMAC (tests
// only; SignWith refuses it unless RegisterTestAlgorithm ran).
func NewTestHMACSigner(key TestHMACKey) Signer { return hmacTestSigner{key: key} }

type hmacTestSigner struct{ key TestHMACKey }

func (s hmacTestSigner) Alg() string { return AlgTestHMAC }

func (s hmacTestSigner) KeyID() string {
	id, _ := KeyIDFor(AlgTestHMAC, s.key)
	return id
}

func (s hmacTestSigner) Public() crypto.PublicKey { return s.key }

func (s hmacTestSigner) Sign(msg []byte) ([]byte, error) {
	if len(s.key) == 0 {
		return nil, errors.New("edgeconfig: empty test key")
	}
	return hmacTestSum(s.key, msg), nil
}

// String keeps the key out of %v.
func (s hmacTestSigner) String() string { return AlgTestHMAC + " signer " + s.KeyID() }
