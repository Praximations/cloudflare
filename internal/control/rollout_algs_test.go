package control

import (
	"crypto/ed25519"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// RolloutState.SigningKeyAlgs gives the algorithm of each signing key, in
// the order of SigningKeys (unchanged: key ids only), and is an empty list
// without keys, like SigningKeys.
func TestRolloutSigningKeyAlgs(t *testing.T) {
	pubA, privA, _ := ed25519.GenerateKey(nil)
	pubB, privB, _ := ed25519.GenerateKey(nil)
	ml := mldsaSigner(t)
	e := newRolloutEnv(t, nil, func(o *Options) {
		o.SigningKeys = []ed25519.PrivateKey{privA, privB}
		o.Signers = []edgeconfig.Signer{ml}
	})
	st := e.state()
	wantIDs := []string{edgeconfig.KeyID(pubA), edgeconfig.KeyID(pubB), ml.KeyID()}
	wantAlgs := []string{edgeconfig.AlgEd25519, edgeconfig.AlgEd25519, edgeconfig.AlgMLDSA65}
	if !slices.Equal(st.SigningKeys, wantIDs) || !slices.Equal(st.SigningKeyAlgs, wantAlgs) {
		t.Fatalf("signing_keys %v, signing_key_algs %v; want %v and %v", st.SigningKeys, st.SigningKeyAlgs, wantIDs, wantAlgs)
	}
	raw, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{
		`"signing_keys":["` + strings.Join(wantIDs, `","`) + `"]`,
		`"signing_key_algs":["ed25519","ed25519","mldsa65"]`,
	} {
		if !strings.Contains(string(raw), field) {
			t.Errorf("rollout state lacks %s: %s", field, raw)
		}
	}

	dev := newRolloutEnv(t, nil, func(o *Options) { o.DevMode = true })
	raw, err = json.Marshal(dev.state())
	if err != nil {
		t.Fatal(err)
	}
	if s := string(raw); !strings.Contains(s, `"signing_keys":[]`) || !strings.Contains(s, `"signing_key_algs":[]`) {
		t.Errorf("unsigned rollout state: want empty signing_keys and signing_key_algs: %s", s)
	}
}
