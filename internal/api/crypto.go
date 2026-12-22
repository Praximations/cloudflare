package api

import (
	"net/http"
	"strings"
	"time"

	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/tlskex"
)

// getCrypto serves GET /api/v1/crypto: the crypto inventory of the running
// control plane (control.Service.CryptoReport, source "live"): every key
// and algorithm in use with its status. It holds no secret. Read
// permission, global (zone-scoped tokens are refused: the report covers
// every tenant); the fleet and admin-token items and file paths are only
// in the report for roles holding the fleet permission (admin). Not
// audited (a read).
func (s *server) getCrypto(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFromContext(r.Context())
	live := control.CryptoLive{Fleet: p.Role.Allows(PermFleet)}
	if s.kex != nil {
		live.Kex = CryptoKex(s.kex.Snapshot())
	}
	if live.Fleet {
		inv := s.cryptoAdminTokens(time.Now())
		live.AdminTokens = &inv
	}
	rep, err := s.svc.CryptoReport(r.Context(), live)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, rep) // Cache-Control: no-store
}

// cryptoAdminTokens is the admin token inventory: the token store's
// tokens and the in-memory Options.Tokens (legacy: their holder keeps the
// token itself).
func (s *server) cryptoAdminTokens(now time.Time) control.CryptoAdminTokens {
	inv := control.CryptoAdminTokens{ByRole: map[string]int{}}
	if s.store != nil {
		inv = s.store.CryptoInventory(now)
	}
	if n := len(s.tokens); n > 0 {
		inv.ByRole[string(RoleAdmin)] += n
		inv.Legacy += n
	}
	return inv
}

// CryptoInventory counts the tokens in use by role, the legacy ones
// (named "token:<i>": their file holds the token itself), the expired ones
// and those ending within control.AdminTokenExpiryWarning of now. It
// never returns a digest.
func (s *TokenStore) CryptoInventory(now time.Time) control.CryptoAdminTokens {
	inv := control.CryptoAdminTokens{ByRole: map[string]int{}}
	for _, t := range s.cur.Load().specs {
		inv.ByRole[string(t.Role)]++
		if strings.HasPrefix(t.Name, "token:") {
			inv.Legacy++
		}
		switch {
		case t.Expires.IsZero():
		case !now.Before(t.Expires):
			inv.Expired++
		case t.Expires.Sub(now) <= control.AdminTokenExpiryWarning:
			inv.ExpiringSoon++
		}
	}
	return inv
}

// CryptoKex converts a key-exchange monitor's report for the crypto report
// (control cannot import tlskex). Labels: the hybrid groups count as
// hybrid; X25519, P-256, P-384, P-521 and TLS 1.2 as classical; plaintext
// as plaintext; "other" (a TLS 1.3 group outside tlskex's list, such as
// MLKEM1024) and "unknown" as other. DefaultsClassical is set when the
// self-test failed with tlskex.ErrDefaultClassical.
func CryptoKex(r tlskex.Report) *control.CryptoKex {
	k := &control.CryptoKex{SelfTest: control.CryptoSelfTest{
		Ran:               r.SelfTest.Ran,
		OK:                r.SelfTest.OK,
		DefaultsClassical: r.SelfTest.Ran && !r.SelfTest.OK && strings.Contains(r.SelfTest.Error, tlskex.ErrDefaultClassical.Error()),
		Error:             r.SelfTest.Error,
	}}
	for _, path := range tlskex.Paths() {
		pr, ok := r.Paths[path]
		if !ok {
			continue
		}
		p := control.CryptoKexPath{
			Path: string(path), Total: pr.Total, Hybrid: pr.Hybrid,
			Counts: make(map[string]uint64, len(pr.Counts)), Last: pr.Last.Label, LastAt: pr.LastAt,
		}
		for label, n := range pr.Counts {
			p.Counts[label] = n
			switch label {
			case tlskex.LabelX25519MLKEM768, tlskex.LabelSecP256r1MLKEM768, tlskex.LabelSecP384r1MLKEM1024:
			case tlskex.LabelX25519, tlskex.LabelP256, tlskex.LabelP384, tlskex.LabelP521, tlskex.LabelTLS12:
				p.Classical += n
			case tlskex.LabelPlaintext:
				p.Plaintext += n
			default: // LabelOther, LabelUnknown
				p.Other += n
			}
		}
		k.Paths = append(k.Paths, p)
	}
	return k
}
