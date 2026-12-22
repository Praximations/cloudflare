package certs

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeACME is a minimal in-memory RFC 8555 CA for tests. It does not verify
// JWS signatures (the acme client's own tests cover that); it validates a
// challenge by calling validate, and signs certificates with a DevCA.
type fakeACME struct {
	srv *httptest.Server
	ca  *DevCA

	mu sync.Mutex
	// Knobs; set them through locked.
	validate       func(typ, domain, token string) bool // nil accepts every challenge
	offer          []string                             // challenge types offered for non-wildcards
	rateLimited    bool                                 // newOrder answers rateLimited
	retryAfter     string                               // Retry-After sent with rateLimited, if any
	rejectAccounts bool
	holdValidation bool              // accepted challenges stay "processing"
	authzStatus    map[string]string // identifier ("*.x" for wildcards) -> initial authz status; default pending
	signOtherKey   bool              // finalize certifies a key other than the CSR's
	// asyncFinalize makes finalize answer "processing" without a Location
	// header, as Pebble does; the order is valid when next polled.
	asyncFinalize bool
	// rejectFinalize makes finalize answer badCSR; the order stays ready.
	rejectFinalize bool
	// rejectNonces is how many of the next JWS requests are answered
	// badNonce, whatever their nonce.
	rejectNonces int
	// rollover: account key change, onlyReturnExisting lookups and
	// signature checks (acme_rollover_fake_test.go).
	rollover fakeRollover

	// Observations.
	accountRequests int
	contacts        [][]string
	accepted        []string // "type:identifier"
	badNonces       int      // requests answered badNonce
	unknownKIDs     int      // requests signed by an account the CA does not know

	nonce    int
	seq      int
	accounts map[string]string // JWK -> account URL
	orders   map[string]*fakeOrder
	authzs   map[string]*fakeAuthz
	chals    map[string]*fakeChal
}

type fakeOrder struct {
	id          string
	status      string
	identifiers []string // as requested, "*." included
	authzIDs    []string
	chainPEM    []byte
}

type fakeAuthz struct {
	id       string
	status   string
	ident    string // as requested, "*." included
	chalIDs  []string
	wildcard bool
}

type fakeChal struct {
	id, typ, token, status, authzID string
	errDetail                       string
}

func newFakeACME(t *testing.T) *fakeACME {
	t.Helper()
	f := &fakeACME{
		ca:          newTestCA(t, 0),
		offer:       []string{challengeHTTP01, challengeDNS01},
		authzStatus: map[string]string{},
		accounts:    map[string]string{},
		orders:      map[string]*fakeOrder{},
		authzs:      map[string]*fakeAuthz{},
		chals:       map[string]*fakeChal{},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /dir", f.handleDirectory)
	mux.HandleFunc("GET /nonce", func(http.ResponseWriter, *http.Request) {}) // also serves HEAD
	mux.HandleFunc("POST /account", f.handleNewAccount)
	mux.HandleFunc("POST /order", f.handleNewOrder)
	mux.HandleFunc("POST /order/{id}", f.handleOrder)
	mux.HandleFunc("POST /authz/{id}", f.handleAuthz)
	mux.HandleFunc("POST /chal/{id}", f.handleChallenge)
	mux.HandleFunc("POST /finalize/{id}", f.handleFinalize)
	mux.HandleFunc("POST /cert/{id}", f.handleCert)
	mux.HandleFunc("POST /key-change", f.handleKeyChange) // acme_rollover_fake_test.go
	f.srv = httptest.NewServer(f.withNonce(f.checkJWS(mux)))
	t.Cleanup(f.srv.Close)
	return f
}

// locked runs fn with the server state locked, to set knobs or read
// observations.
func (f *fakeACME) locked(fn func(f *fakeACME)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f)
}

func (f *fakeACME) url(path string) string { return f.srv.URL + path }

func (f *fakeACME) withNonce(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.nonce++
		n := f.nonce
		f.mu.Unlock()
		w.Header().Set("Replay-Nonce", "nonce-"+strconv.Itoa(n))
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// checkJWS answers requests the way a CA does before routing them: a
// share of nonces is rejected (rejectNonces), and a request signed with a
// key ID (account URL) the CA does not know gets accountDoesNotExist.
func (f *fakeACME) checkJWS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			next.ServeHTTP(w, r)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			problem(w, http.StatusBadRequest, "malformed", err.Error(), "")
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		var msg struct {
			Protected string `json:"protected"`
		}
		var hdr struct {
			KID string `json:"kid"`
		}
		if json.Unmarshal(body, &msg) == nil {
			if raw, err := base64.RawURLEncoding.DecodeString(msg.Protected); err == nil {
				_ = json.Unmarshal(raw, &hdr)
			}
		}
		f.mu.Lock()
		reject := f.rejectNonces > 0
		if reject {
			f.rejectNonces--
			f.badNonces++
		}
		unknown := !reject && hdr.KID != "" && !slices.Contains(slices.Collect(maps.Values(f.accounts)), hdr.KID)
		if unknown {
			f.unknownKIDs++
		}
		badSig := !reject && !unknown && f.badSignature(body, hdr.KID) // acme_rollover_fake_test.go
		f.mu.Unlock()
		switch {
		case reject:
			problem(w, http.StatusBadRequest, "badNonce", "JWS has an invalid anti-replay nonce", "")
		case unknown:
			problem(w, http.StatusBadRequest, "accountDoesNotExist", "Account "+hdr.KID+" not found.", "")
		case badSig:
			problem(w, http.StatusUnauthorized, "unauthorized", "JWS signature does not verify with the account key", "")
		default:
			next.ServeHTTP(w, r)
		}
	})
}

// forgetAccounts drops every account, as a CA reset does.
func (f *fakeACME) forgetAccounts() {
	f.locked(func(f *fakeACME) { clear(f.accounts) })
}

func (f *fakeACME) handleDirectory(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, "", map[string]any{
		"newNonce":   f.url("/nonce"),
		"newAccount": f.url("/account"),
		"newOrder":   f.url("/order"),
		"revokeCert": f.url("/revoke"),
		"keyChange":  f.url("/key-change"),
		"meta":       map[string]any{"termsOfService": f.url("/terms")},
	})
}

func (f *fakeACME) handleNewAccount(w http.ResponseWriter, r *http.Request) {
	hdr, payload, ok := readJWS(w, r)
	if !ok {
		return
	}
	var req struct {
		TermsAgreed        bool     `json:"termsOfServiceAgreed"`
		Contact            []string `json:"contact"`
		OnlyReturnExisting bool     `json:"onlyReturnExisting"`
	}
	if err := json.Unmarshal(payload, &req); err != nil {
		problem(w, http.StatusBadRequest, "malformed", err.Error(), "")
		return
	}
	if req.OnlyReturnExisting {
		f.lookupAccount(w, string(hdr["jwk"])) // acme_rollover_fake_test.go
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.accountRequests++
	f.contacts = append(f.contacts, req.Contact)
	if f.rejectAccounts {
		problem(w, http.StatusForbidden, "unauthorized", "accounts disabled", "")
		return
	}
	if !req.TermsAgreed {
		problem(w, http.StatusForbidden, "userActionRequired", "must agree to terms", "")
		return
	}
	jwk := string(hdr["jwk"])
	if u, ok := f.accounts[jwk]; ok {
		writeJSON(w, http.StatusOK, u, map[string]any{"status": "valid"})
		return
	}
	u := f.url("/account/" + f.nextID())
	f.accounts[jwk] = u
	writeJSON(w, http.StatusCreated, u, map[string]any{"status": "valid", "contact": req.Contact})
}

func (f *fakeACME) handleNewOrder(w http.ResponseWriter, r *http.Request) {
	_, payload, ok := readJWS(w, r)
	if !ok {
		return
	}
	var req struct {
		Identifiers []struct{ Type, Value string } `json:"identifiers"`
	}
	if err := json.Unmarshal(payload, &req); err != nil || len(req.Identifiers) == 0 {
		problem(w, http.StatusBadRequest, "malformed", "bad order", "")
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.rateLimited {
		problem(w, http.StatusTooManyRequests, "rateLimited", "too many certificates", f.retryAfter)
		return
	}
	o := &fakeOrder{id: f.nextID(), status: "pending"}
	for _, id := range req.Identifiers {
		o.identifiers = append(o.identifiers, id.Value)
		o.authzIDs = append(o.authzIDs, f.newAuthz(id.Value).id)
	}
	f.orders[o.id] = o
	f.refreshOrder(o)
	writeJSON(w, http.StatusCreated, f.url("/order/"+o.id), f.orderJSON(o))
}

// newAuthz creates an authorization for ident. Callers hold f.mu.
func (f *fakeACME) newAuthz(ident string) *fakeAuthz {
	a := &fakeAuthz{id: f.nextID(), status: "pending", ident: ident, wildcard: strings.HasPrefix(ident, "*.")}
	if st, ok := f.authzStatus[ident]; ok {
		a.status = st
	}
	types := f.offer
	if a.wildcard {
		types = []string{challengeDNS01}
	}
	for _, typ := range types {
		c := &fakeChal{id: f.nextID(), typ: typ, token: "token-" + f.nextID(), status: "pending", authzID: a.id}
		f.chals[c.id] = c
		a.chalIDs = append(a.chalIDs, c.id)
	}
	f.authzs[a.id] = a
	return a
}

func (f *fakeACME) handleOrder(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := readJWS(w, r); !ok {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	o, ok := f.orders[r.PathValue("id")]
	if !ok {
		problem(w, http.StatusNotFound, "malformed", "no such order", "")
		return
	}
	f.refreshOrder(o)
	writeJSON(w, http.StatusOK, f.url("/order/"+o.id), f.orderJSON(o))
}

// refreshOrder moves a pending order to ready once every authz is valid,
// and a processing (finalized) order to valid. Callers hold f.mu.
func (f *fakeACME) refreshOrder(o *fakeOrder) {
	if o.status == "processing" {
		o.status = "valid"
		return
	}
	if o.status != "pending" {
		return
	}
	for _, id := range o.authzIDs {
		switch f.authzs[id].status {
		case "invalid":
			o.status = "invalid"
			return
		case "valid":
		default:
			return
		}
	}
	o.status = "ready"
}

func (f *fakeACME) handleAuthz(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := readJWS(w, r); !ok {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	a, ok := f.authzs[r.PathValue("id")]
	if !ok {
		problem(w, http.StatusNotFound, "malformed", "no such authorization", "")
		return
	}
	writeJSON(w, http.StatusOK, "", f.authzJSON(a))
}

func (f *fakeACME) handleChallenge(w http.ResponseWriter, r *http.Request) {
	_, payload, ok := readJWS(w, r)
	if !ok {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.chals[r.PathValue("id")]
	if !ok {
		problem(w, http.StatusNotFound, "malformed", "no such challenge", "")
		return
	}
	a := f.authzs[c.authzID]
	if len(payload) > 0 && c.status == "pending" { // a response, not a POST-as-GET
		f.accepted = append(f.accepted, c.typ+":"+a.ident)
		c.status = "processing"
		if !f.holdValidation {
			f.validateChallenge(a, c)
		}
	}
	writeJSON(w, http.StatusOK, "", f.chalJSON(c))
}

// validateChallenge settles c and its authorization. Callers hold f.mu.
func (f *fakeACME) validateChallenge(a *fakeAuthz, c *fakeChal) {
	domain := strings.TrimPrefix(a.ident, "*.")
	if f.validate == nil || f.validate(c.typ, domain, c.token) {
		c.status, a.status = "valid", "valid"
		return
	}
	c.status, a.status = "invalid", "invalid"
	c.errDetail = "challenge material not found"
}

func (f *fakeACME) handleFinalize(w http.ResponseWriter, r *http.Request) {
	_, payload, ok := readJWS(w, r)
	if !ok {
		return
	}
	var req struct {
		CSR string `json:"csr"`
	}
	if err := json.Unmarshal(payload, &req); err != nil {
		problem(w, http.StatusBadRequest, "malformed", err.Error(), "")
		return
	}
	der, err := base64.RawURLEncoding.DecodeString(req.CSR)
	if err != nil {
		problem(w, http.StatusBadRequest, "badCSR", err.Error(), "")
		return
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err == nil {
		err = csr.CheckSignature()
	}
	if err != nil {
		problem(w, http.StatusBadRequest, "badCSR", err.Error(), "")
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	o, ok := f.orders[r.PathValue("id")]
	if !ok || o.status != "ready" {
		problem(w, http.StatusForbidden, "orderNotReady", "order is not ready", "")
		return
	}
	if f.rejectFinalize {
		problem(w, http.StatusBadRequest, "badCSR", "CSR refused", "")
		return
	}
	if !sameSet(csr.DNSNames, o.identifiers) {
		problem(w, http.StatusBadRequest, "badCSR", fmt.Sprintf("CSR names %v != order %v", csr.DNSNames, o.identifiers), "")
		return
	}
	pub := csr.PublicKey
	if f.signOtherKey {
		other, err := GenerateKey()
		if err != nil {
			problem(w, http.StatusInternalServerError, "serverInternal", err.Error(), "")
			return
		}
		pub = other.Public()
	}
	iss, err := f.ca.sign(pub, csr.DNSNames, time.Now())
	if err != nil {
		problem(w, http.StatusInternalServerError, "serverInternal", err.Error(), "")
		return
	}
	o.chainPEM = EncodeChainPEM(iss.ChainDER)
	if f.asyncFinalize {
		o.status = "processing" // valid at the next poll (refreshOrder)
		writeJSON(w, http.StatusOK, "", f.orderJSON(o))
		return
	}
	o.status = "valid"
	writeJSON(w, http.StatusOK, f.url("/order/"+o.id), f.orderJSON(o))
}

func (f *fakeACME) handleCert(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := readJWS(w, r); !ok {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	o, ok := f.orders[r.PathValue("id")]
	if !ok || o.chainPEM == nil {
		problem(w, http.StatusNotFound, "malformed", "no certificate", "")
		return
	}
	w.Header().Set("Content-Type", "application/pem-certificate-chain")
	_, _ = w.Write(o.chainPEM)
}

func (f *fakeACME) orderJSON(o *fakeOrder) map[string]any {
	ids := make([]map[string]string, len(o.identifiers))
	for i, v := range o.identifiers {
		ids[i] = map[string]string{"type": "dns", "value": v}
	}
	authzs := make([]string, len(o.authzIDs))
	for i, id := range o.authzIDs {
		authzs[i] = f.url("/authz/" + id)
	}
	m := map[string]any{
		"status":         o.status,
		"identifiers":    ids,
		"authorizations": authzs,
		"finalize":       f.url("/finalize/" + o.id),
	}
	if o.status == "valid" {
		m["certificate"] = f.url("/cert/" + o.id)
	}
	return m
}

func (f *fakeACME) authzJSON(a *fakeAuthz) map[string]any {
	chals := make([]map[string]any, len(a.chalIDs))
	for i, id := range a.chalIDs {
		chals[i] = f.chalJSON(f.chals[id])
	}
	return map[string]any{
		"status":     a.status,
		"identifier": map[string]string{"type": "dns", "value": strings.TrimPrefix(a.ident, "*.")},
		"wildcard":   a.wildcard,
		"challenges": chals,
	}
}

func (f *fakeACME) chalJSON(c *fakeChal) map[string]any {
	m := map[string]any{"type": c.typ, "url": f.url("/chal/" + c.id), "token": c.token, "status": c.status}
	if c.errDetail != "" {
		m["error"] = map[string]any{"type": "urn:ietf:params:acme:error:unauthorized", "detail": c.errDetail}
	}
	return m
}

func (f *fakeACME) nextID() string {
	f.seq++
	return strconv.Itoa(f.seq)
}

// readJWS decodes a flattened JWS request body, returning the protected
// header fields and the payload (empty for POST-as-GET). It answers bad
// requests itself and then reports !ok.
func readJWS(w http.ResponseWriter, r *http.Request) (map[string]json.RawMessage, []byte, bool) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		problem(w, http.StatusBadRequest, "malformed", err.Error(), "")
		return nil, nil, false
	}
	var msg struct {
		Protected string `json:"protected"`
		Payload   string `json:"payload"`
	}
	if err := json.Unmarshal(body, &msg); err != nil {
		problem(w, http.StatusBadRequest, "malformed", err.Error(), "")
		return nil, nil, false
	}
	hdrJSON, err1 := base64.RawURLEncoding.DecodeString(msg.Protected)
	payload, err2 := base64.RawURLEncoding.DecodeString(msg.Payload)
	var hdr map[string]json.RawMessage
	if err1 != nil || err2 != nil || json.Unmarshal(hdrJSON, &hdr) != nil {
		problem(w, http.StatusBadRequest, "malformed", "bad JWS encoding", "")
		return nil, nil, false
	}
	return hdr, payload, true
}

func writeJSON(w http.ResponseWriter, status int, location string, v any) {
	if location != "" {
		w.Header().Set("Location", location)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func problem(w http.ResponseWriter, status int, typ, detail, retryAfter string) {
	if retryAfter != "" {
		w.Header().Set("Retry-After", retryAfter)
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"type":   "urn:ietf:params:acme:error:" + typ,
		"detail": detail,
		"status": status,
	})
}

func sameSet(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}
