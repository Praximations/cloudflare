package edgeconfig

import (
	"crypto"
	"errors"
)

// algTestHMAC is the test-only second signature algorithm (AlgTestHMAC,
// testalg.go), registered for this package's tests: its "public key" is
// an HMAC-SHA256 key, so both sides hold the same secret. It exists to
// prove the multi-algorithm rules (AND across algorithms, namespaced key
// ids, what an older edge does with a new algorithm's signature, trusted
// versus required algorithms) before a real second algorithm (ML-DSA) is
// registered.
const algTestHMAC = AlgTestHMAC

// testHMACKey is algTestHMAC's key type.
type testHMACKey = TestHMACKey

func init() { RegisterTestAlgorithm() }

func testHMAC(k testHMACKey, msg []byte) []byte { return hmacTestSum(k, msg) }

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
