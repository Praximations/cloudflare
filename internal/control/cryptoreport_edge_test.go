package control

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"slices"
	"testing"

	edgepkg "github.com/Praximations/cloudflare/internal/edge"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// TestCryptoMirrorsEdgeConstants: the report rates certificates with the
// edges' cert_expiring lead and folds the edges' alarm strings, so its
// copies must equal the edge package's; and every config signing
// algorithm the edges accept must be classified.
func TestCryptoMirrorsEdgeConstants(t *testing.T) {
	if CertExpiryWarning != edgepkg.DefaultCertExpiryWarning ||
		CertExpiryWarningFraction != edgepkg.DefaultCertExpiryWarningFraction ||
		CertExpiryWarningFractionMax != edgepkg.DefaultCertExpiryWarningFractionMax {
		t.Errorf("certificate lead %v/%v/%v, edge %v/%v/%v",
			CertExpiryWarning, CertExpiryWarningFraction, CertExpiryWarningFractionMax,
			edgepkg.DefaultCertExpiryWarning, edgepkg.DefaultCertExpiryWarningFraction, edgepkg.DefaultCertExpiryWarningFractionMax)
	}
	want := []string{
		edgepkg.AlarmSigAlgRequirablePrefix, edgepkg.AlarmSigAlgUnsignedPrefix, edgepkg.AlarmUnsignedConfig,
		edgepkg.AlarmLKGUntrusted, edgepkg.AlarmLKGCorrupt, edgepkg.AlarmPQUnavailable,
		edgepkg.AlarmControlLinkClassical, edgepkg.AlarmControlLinkPlaintext, edgepkg.AlarmAdminPlaintext, edgepkg.AlarmControlKexRefused,
		edgepkg.AlarmTunnelKexClassicalPrefix, edgepkg.AlarmCertExpiredPrefix, edgepkg.AlarmCertExpiringPrefix,
	}
	if got := cryptoEdgeAlarmNames(); !slices.Equal(got, want) {
		t.Errorf("edge alarms\n got %q\nwant %q", got, want)
	}

	// Every registered algorithm that a key of a known type maps to is
	// classified (a new algorithm needs a signingAlg case).
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	pubs := []crypto.PublicKey{edPub, ec.Public(), rk.Public()}
	for _, p := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		k, err := mldsa.GenerateKey(p)
		if err != nil {
			t.Fatal(err)
		}
		pubs = append(pubs, k.PublicKey())
	}
	seen := map[string]bool{}
	for _, pub := range pubs {
		alg, ok := edgeconfig.AlgorithmOf(pub)
		if !ok {
			continue
		}
		seen[alg] = true
		if !slices.Contains(signingAlgs, alg) {
			t.Errorf("algorithm %q (%T) is not in signingAlgs", alg, pub)
		}
	}
	for _, alg := range signingAlgs {
		if _, _, q, ok := signingAlg(alg); !ok || q == "" {
			t.Errorf("signingAlg(%q) = %q, %v", alg, q, ok)
		}
		if !seen[alg] {
			t.Errorf("no test key for %q", alg)
		}
	}
}
