package api

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// GET /api/v1/config/rollout lists, beside signing_keys (key ids, as
// before), signing_key_algs: each key's signature algorithm, in the same
// order. GET /api/v1/config/status carries the same in its rollout state.
func TestRolloutSigningKeyAlgsEndpoint(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	mk, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	ml, err := edgeconfig.NewMLDSA65Signer(mk)
	if err != nil {
		t.Fatal(err)
	}
	e := newFleetAPI(t, func(o *control.Options) {
		o.SigningKeys = []ed25519.PrivateKey{priv}
		o.Signers = []edgeconfig.Signer{ml}
	})
	wantIDs := []string{edgeconfig.KeyID(pub), ml.KeyID()}
	wantAlgs := []string{"ed25519", "mldsa65"}

	raw := e.do(t, "GET", "/api/v1/config/rollout", nil).want(t, http.StatusOK).body
	var got struct {
		SigningKeys    []string `json:"signing_keys"`
		SigningKeyAlgs []string `json:"signing_key_algs"`
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.SigningKeys, wantIDs) || !slices.Equal(got.SigningKeyAlgs, wantAlgs) {
		t.Fatalf("GET /config/rollout: signing_keys %v, signing_key_algs %v; want %v and %v", got.SigningKeys, got.SigningKeyAlgs, wantIDs, wantAlgs)
	}
	// signing_keys is unchanged for existing clients: a list of key id
	// strings.
	if want := `"signing_keys":["` + strings.Join(wantIDs, `","`) + `"]`; !strings.Contains(string(raw), want) {
		t.Errorf("GET /config/rollout lacks %s: %s", want, raw)
	}

	var status struct {
		Rollout *struct {
			SigningKeys    []string `json:"signing_keys"`
			SigningKeyAlgs []string `json:"signing_key_algs"`
		} `json:"rollout"`
	}
	e.do(t, "GET", "/api/v1/config/status", nil).want(t, http.StatusOK).decode(t, &status)
	if r := status.Rollout; r == nil || !slices.Equal(r.SigningKeys, wantIDs) || !slices.Equal(r.SigningKeyAlgs, wantAlgs) {
		t.Errorf("GET /config/status rollout: %+v; want signing_keys %v and signing_key_algs %v", r, wantIDs, wantAlgs)
	}
}
