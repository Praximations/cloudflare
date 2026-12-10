package certs

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	mathrand "math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/acme"
)

// ACME challenge types this package can answer.
const (
	challengeHTTP01 = "http-01"
	challengeDNS01  = "dns-01"
)

const (
	// cleanupTimeout bounds Solver.CleanUp, which runs on a context detached
	// from the (possibly already cancelled) issuance context.
	cleanupTimeout = 30 * time.Second
	// maxRequestRetries bounds the ACME client's retries of one request
	// after a transient failure (5xx, bad nonce).
	maxRequestRetries = 4
	// retryBaseDelay and maxRetryDelay shape the exponential backoff
	// between those retries.
	retryBaseDelay = 250 * time.Millisecond
	maxRetryDelay  = 5 * time.Second
	// userAgent identifies this client to the CA.
	userAgent = "platform-certs"

	// Bounds of the HTTP client NewACMEHTTPClient returns (also the
	// issuer's default). acmeRequestTimeout bounds one request to the CA,
	// body included; the issuance as a whole is bounded by its context.
	acmeRequestTimeout    = 30 * time.Second
	acmeDialTimeout       = 10 * time.Second
	acmeTLSTimeout        = 10 * time.Second
	acmeIdleConns         = 4
	acmeIdleConnTimeout   = 90 * time.Second
	acmeMaxResponseHeader = 64 << 10
)

// ACMEOptions configures an ACMEIssuer.
type ACMEOptions struct {
	// DirectoryURL is the CA's ACME directory (http or https URL).
	DirectoryURL string
	// AccountKey is the ACME account key (ECDSA or RSA). It is registered
	// with the CA on first use.
	AccountKey crypto.Signer
	// Email is an optional account contact address.
	Email string
	// HTTPClient is used for every request to the CA; nil means
	// NewACMEHTTPClient(nil) (the system roots). To trust a private ACME
	// CA (Pebble, an internal CA) without touching the process-wide trust
	// store, pass NewACMEHTTPClient with that CA's roots.
	HTTPClient *http.Client
	// Solvers answer challenges; at most one per type ("http-01", "dns-01").
	// Their order is the default preference when an IssueRequest names no
	// challenge types.
	Solvers []Solver
	// Logger receives progress and cleanup-failure logs; nil means
	// slog.Default().
	Logger *slog.Logger
}

// ACMEIssuer obtains certificates from an RFC 8555 CA such as Let's Encrypt.
// It is safe for concurrent use.
type ACMEIssuer struct {
	client       *acme.Client
	email        string
	solvers      map[string]Solver
	defaultPrefs []string // solver types in configuration order
	log          *slog.Logger

	// regSem is a one-slot semaphore guarding registered. It is a channel
	// rather than a mutex so that waiting for it honours the context.
	regSem     chan struct{}
	registered bool
}

var _ Issuer = (*ACMEIssuer)(nil)

// RetryAfterError is returned by ACMEIssuer.Issue when the CA rate-limits
// the request. After is the CA's Retry-After hint, or zero if it gave none.
type RetryAfterError struct {
	After time.Duration
	Err   error
}

// Error implements error.
func (e *RetryAfterError) Error() string {
	if e.After > 0 {
		return fmt.Sprintf("certs: rate limited by the CA, retry after %s: %v", e.After, e.Err)
	}
	return fmt.Sprintf("certs: rate limited by the CA: %v", e.Err)
}

// Unwrap returns the underlying CA error.
func (e *RetryAfterError) Unwrap() error { return e.Err }

// NewACMEIssuer validates o and returns an issuer. It makes no network
// requests; the account is registered lazily by the first Issue.
func NewACMEIssuer(o ACMEOptions) (*ACMEIssuer, error) {
	if err := checkDirectoryURL(o.DirectoryURL); err != nil {
		return nil, err
	}
	if err := checkAccountKey(o.AccountKey); err != nil {
		return nil, err
	}
	if o.Email != "" && !strings.Contains(o.Email, "@") {
		return nil, fmt.Errorf("certs: invalid ACME contact email %q", o.Email)
	}
	solvers, prefs, err := indexSolvers(o.Solvers)
	if err != nil {
		return nil, err
	}
	log := o.Logger
	if log == nil {
		log = slog.Default()
	}
	hc := o.HTTPClient
	if hc == nil {
		hc = NewACMEHTTPClient(nil)
	}
	return &ACMEIssuer{
		client: &acme.Client{
			Key:          o.AccountKey,
			HTTPClient:   hc,
			DirectoryURL: o.DirectoryURL,
			RetryBackoff: retryBackoff,
			UserAgent:    userAgent,
		},
		email:        o.Email,
		solvers:      solvers,
		defaultPrefs: prefs,
		log:          log.With("issuer", "acme"),
		regSem:       make(chan struct{}, 1),
	}, nil
}

// NewACMEHTTPClient returns an HTTP client for an ACME CA: TLS 1.2 or
// later verified against roots (nil means the system roots), the proxy
// from the environment (never for loopback addresses), and bounds on
// dialing, the TLS handshake, response headers and every request
// (acmeRequestTimeout). Pass roots to trust a private ACME CA, such as
// Pebble in tests or an internal step-ca, for the issuer alone.
func NewACMEHTTPClient(roots *x509.CertPool) *http.Client {
	return &http.Client{
		Timeout: acmeRequestTimeout,
		Transport: &http.Transport{
			Proxy:                  http.ProxyFromEnvironment,
			DialContext:            (&net.Dialer{Timeout: acmeDialTimeout, KeepAlive: 30 * time.Second}).DialContext,
			TLSClientConfig:        &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout:    acmeTLSTimeout,
			ResponseHeaderTimeout:  acmeRequestTimeout,
			MaxIdleConns:           acmeIdleConns,
			MaxIdleConnsPerHost:    acmeIdleConns,
			IdleConnTimeout:        acmeIdleConnTimeout,
			MaxResponseHeaderBytes: acmeMaxResponseHeader,
			ForceAttemptHTTP2:      true,
		},
	}
}

func checkDirectoryURL(s string) error {
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return fmt.Errorf("certs: invalid ACME directory URL %q", s)
	}
	return nil
}

func checkAccountKey(k crypto.Signer) error {
	if k == nil {
		return errors.New("certs: ACME account key is required")
	}
	switch k.Public().(type) {
	case *ecdsa.PublicKey, *rsa.PublicKey:
		return nil
	}
	return fmt.Errorf("certs: unsupported ACME account key type %T (want ECDSA or RSA)", k)
}

// indexSolvers maps solvers by type and returns their types in order.
func indexSolvers(list []Solver) (map[string]Solver, []string, error) {
	if len(list) == 0 {
		return nil, nil, errors.New("certs: ACME issuer needs at least one challenge solver")
	}
	solvers := make(map[string]Solver, len(list))
	prefs := make([]string, 0, len(list))
	for i, s := range list {
		if s == nil {
			return nil, nil, fmt.Errorf("certs: ACME solver %d is nil", i)
		}
		typ := s.Type()
		if typ != challengeHTTP01 && typ != challengeDNS01 {
			return nil, nil, fmt.Errorf("certs: unsupported ACME solver type %q", typ)
		}
		if _, dup := solvers[typ]; dup {
			return nil, nil, fmt.Errorf("certs: duplicate ACME solver for %s", typ)
		}
		solvers[typ] = s
		prefs = append(prefs, typ)
	}
	return solvers, prefs, nil
}

// Name implements Issuer.
func (a *ACMEIssuer) Name() string { return "acme" }

// Issue implements Issuer. It runs one ACME order for req.Hostnames: it
// satisfies each pending authorization with a challenge chosen by
// req.Challenges (falling back to the solvers' order), finalizes with a CSR
// signed by req.Key and returns the chain the CA issued. A rate-limited
// request fails with a *RetryAfterError.
func (a *ACMEIssuer) Issue(ctx context.Context, req IssueRequest) (*Issued, error) {
	if err := checkRequest(req); err != nil {
		return nil, err
	}
	iss, err := a.issue(ctx, req)
	if err != nil && accountGone(err) && ctx.Err() == nil {
		// The CA no longer knows the account this issuer registered (a CA
		// reset, as Pebble's on restart or a staging wipe, or an account
		// deleted by its operator): register the key again and retry once,
		// rather than failing every issuance until the process restarts.
		a.log.Warn("acme: the CA no longer knows the account; registering it again", "err", err)
		a.forgetAccount()
		iss, err = a.issue(ctx, req)
	}
	if err != nil {
		return nil, asRetryAfter(err)
	}
	return iss, nil
}

// accountGone reports whether err says the CA does not know the account.
func accountGone(err error) bool {
	var ae *acme.Error
	return errors.Is(err, acme.ErrNoAccount) ||
		(errors.As(err, &ae) && ae.ProblemType == "urn:ietf:params:acme:error:accountDoesNotExist")
}

// forgetAccount makes the next ensureAccount register the key again, which
// also replaces the account URL (key ID) the client signs with.
func (a *ACMEIssuer) forgetAccount() {
	a.regSem <- struct{}{}
	defer func() { <-a.regSem }()
	a.registered = false
}

func (a *ACMEIssuer) issue(ctx context.Context, req IssueRequest) (*Issued, error) {
	if err := a.ensureAccount(ctx); err != nil {
		return nil, err
	}
	order, err := a.client.AuthorizeOrder(ctx, acme.DomainIDs(req.Hostnames...))
	if err != nil {
		return nil, fmt.Errorf("certs: create ACME order: %w", err)
	}
	// The order URL is only in the Location header of this response
	// (RFC 8555 section 7.4); the order objects fetched later lack it.
	orderURL := order.URI
	if orderURL == "" {
		return nil, errors.New("certs: the CA created an ACME order without a Location")
	}
	prefs := req.Challenges
	if len(prefs) == 0 {
		prefs = a.defaultPrefs
	}
	var todo []pendingAuthz
	for _, u := range order.AuthzURLs {
		p, err := a.pending(ctx, u, prefs)
		if err != nil {
			return nil, err
		}
		if p != nil {
			todo = append(todo, *p)
		}
	}
	if err := a.solve(ctx, todo); err != nil {
		return nil, err
	}
	order, err = a.client.WaitOrder(ctx, orderURL)
	if err != nil {
		return nil, fmt.Errorf("certs: wait for ACME order: %w", err)
	}
	return a.finalize(ctx, orderURL, order.FinalizeURL, req)
}

// ensureAccount registers the account key with the CA once per issuer. A
// failed registration is retried by the next call.
func (a *ACMEIssuer) ensureAccount(ctx context.Context) error {
	select {
	case a.regSem <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-a.regSem }()
	if a.registered {
		return nil
	}
	acct := &acme.Account{}
	if a.email != "" {
		acct.Contact = []string{"mailto:" + a.email}
	}
	_, err := a.client.Register(ctx, acct, acme.AcceptTOS)
	switch {
	case err == nil:
		a.log.Info("acme: registered account")
	case errors.Is(err, acme.ErrAccountAlreadyExists):
		a.log.Debug("acme: using existing account")
	default:
		return fmt.Errorf("certs: register ACME account: %w", err)
	}
	a.registered = true
	return nil
}

// pendingAuthz is an authorization to satisfy and the challenge chosen
// for it.
type pendingAuthz struct {
	authz *acme.Authorization
	chal  *acme.Challenge
	ch    Challenge // the material to publish
}

// pending fetches the authorization at authzURL and chooses its challenge.
// It returns nil for an authorization that is already valid.
func (a *ACMEIssuer) pending(ctx context.Context, authzURL string, prefs []string) (*pendingAuthz, error) {
	authz, err := a.client.GetAuthorization(ctx, authzURL)
	if err != nil {
		return nil, fmt.Errorf("certs: get ACME authorization: %w", err)
	}
	switch authz.Status {
	case acme.StatusValid:
		return nil, nil
	case acme.StatusPending:
	default:
		return nil, fmt.Errorf("certs: ACME authorization for %s is %s", authzName(authz), authz.Status)
	}
	if authz.URI == "" {
		authz.URI = authzURL
	}
	chal, err := chooseChallenge(authz, prefs, a.solvers)
	if err != nil {
		return nil, err
	}
	value, err := a.challengeValue(chal)
	if err != nil {
		return nil, err
	}
	return &pendingAuthz{authz: authz, chal: chal, ch: Challenge{
		Type:   chal.Type,
		Domain: authzDomain(authz),
		Token:  chal.Token,
		Value:  value,
	}}, nil
}

// solve satisfies the authorizations in todo: it publishes the material of
// every challenge, by type, then asks the CA to validate each and waits
// until every authorization is valid. Publishing comes first and together
// because it is the slow part (the control plane's solvers wait until
// every live edge serves the material, through the rollout lane); a
// BatchSolver publishes all of its type in one step. The material is
// always withdrawn afterwards, even if ctx has been cancelled.
func (a *ACMEIssuer) solve(ctx context.Context, todo []pendingAuthz) error {
	var presented []Challenge // attempted, so withdrawn
	defer func() { a.cleanUp(ctx, presented) }()
	for _, typ := range typesOf(todo) {
		var (
			chs   []Challenge
			names []string
		)
		for _, p := range todo {
			if p.ch.Type == typ {
				chs = append(chs, p.ch)
				names = append(names, authzName(p.authz))
				a.log.Info("acme: presenting challenge", "domain", p.ch.Domain, "challenge", typ)
			}
		}
		var err error
		if bs, ok := a.solvers[typ].(BatchSolver); ok {
			presented = append(presented, chs...)
			err = bs.PresentAll(ctx, chs)
		} else {
			for _, ch := range chs {
				presented = append(presented, ch)
				if err = a.solvers[typ].Present(ctx, ch); err != nil {
					break
				}
			}
		}
		if err != nil {
			return fmt.Errorf("certs: present %s challenge for %s: %w", typ, strings.Join(names, ", "), err)
		}
	}
	for _, p := range todo {
		if _, err := a.client.Accept(ctx, p.chal); err != nil {
			return fmt.Errorf("certs: accept %s challenge for %s: %w", p.ch.Type, authzName(p.authz), err)
		}
	}
	for _, p := range todo {
		if _, err := a.client.WaitAuthorization(ctx, p.authz.URI); err != nil {
			return fmt.Errorf("certs: validate %s challenge for %s: %w", p.ch.Type, authzName(p.authz), err)
		}
		a.log.Info("acme: authorization valid", "domain", p.ch.Domain, "challenge", p.ch.Type)
	}
	return nil
}

// typesOf returns the challenge types in todo, in order of first use.
func typesOf(todo []pendingAuthz) []string {
	var types []string
	for _, p := range todo {
		if !slices.Contains(types, p.ch.Type) {
			types = append(types, p.ch.Type)
		}
	}
	return types
}

func (a *ACMEIssuer) challengeValue(chal *acme.Challenge) (string, error) {
	var (
		v   string
		err error
	)
	switch chal.Type {
	case challengeHTTP01:
		v, err = a.client.HTTP01ChallengeResponse(chal.Token)
	case challengeDNS01:
		v, err = a.client.DNS01ChallengeRecord(chal.Token)
	default:
		err = errors.New("unsupported challenge type")
	}
	if err != nil {
		return "", fmt.Errorf("certs: compute %s challenge response: %w", chal.Type, err)
	}
	return v, nil
}

// cleanUp withdraws challenge material, by type (in one step for a
// BatchSolver), on a fresh context with its own timeout, so that it runs
// even when the issuance context is done.
func (a *ACMEIssuer) cleanUp(ctx context.Context, chs []Challenge) {
	if len(chs) == 0 {
		return
	}
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
	defer cancel()
	byType := map[string][]Challenge{}
	var types []string
	for _, ch := range chs {
		if _, ok := byType[ch.Type]; !ok {
			types = append(types, ch.Type)
		}
		byType[ch.Type] = append(byType[ch.Type], ch)
	}
	for _, typ := range types {
		s := a.solvers[typ]
		if bs, ok := s.(BatchSolver); ok {
			if err := bs.CleanUpAll(cctx, byType[typ]); err != nil {
				a.log.Warn("acme: challenge cleanup failed", "challenge", typ, "count", len(byType[typ]), "err", err)
			}
			continue
		}
		for _, ch := range byType[typ] {
			if err := s.CleanUp(cctx, ch); err != nil {
				a.log.Warn("acme: challenge cleanup failed", "domain", ch.Domain, "challenge", typ, "err", err)
			}
		}
	}
}

// finalize submits a CSR for req to the ready order at orderURL and
// returns the issued chain.
func (a *ACMEIssuer) finalize(ctx context.Context, orderURL, finalizeURL string, req IssueRequest) (*Issued, error) {
	tmpl := &x509.CertificateRequest{DNSNames: req.Hostnames}
	csr, err := x509.CreateCertificateRequest(rand.Reader, tmpl, req.Key)
	if err != nil {
		return nil, fmt.Errorf("certs: create CSR: %w", err)
	}
	der, _, err := a.client.CreateOrderCert(ctx, finalizeURL, csr, true)
	if err != nil {
		der, err = a.recoverFinalize(ctx, orderURL, err)
	}
	if err != nil {
		return nil, fmt.Errorf("certs: finalize ACME order: %w", err)
	}
	if len(der) == 0 {
		return nil, errors.New("certs: CA returned an empty certificate chain")
	}
	leaf, err := x509.ParseCertificate(der[0])
	if err != nil {
		return nil, fmt.Errorf("certs: parse issued certificate: %w", err)
	}
	if !publicKeysEqual(leaf.PublicKey, req.Key.Public()) {
		return nil, errors.New("certs: CA issued a certificate for a different key")
	}
	return &Issued{ChainDER: der, NotBefore: leaf.NotBefore, NotAfter: leaf.NotAfter}, nil
}

// recoverFinalize is called when finalizing the order at orderURL failed
// with cause, although the CA may have accepted the CSR. x/crypto/acme
// waits for an order that is still "processing" after finalization at the
// finalize response's Location header, which RFC 8555 does not require:
// CAs that finalize asynchronously and send none (Pebble does) make it
// fail on an empty URL. A response lost on the way back has the same
// effect. So the order is polled at the URL we know: once it is valid,
// its certificate is downloaded; if it is not (still ready, or invalid),
// cause stands.
func (a *ACMEIssuer) recoverFinalize(ctx context.Context, orderURL string, cause error) ([][]byte, error) {
	if ctx.Err() != nil {
		return nil, cause
	}
	o, err := a.client.WaitOrder(ctx, orderURL)
	if err != nil {
		return nil, fmt.Errorf("%w (then polling the order: %v)", cause, err)
	}
	if o.Status != acme.StatusValid || o.CertURL == "" {
		return nil, cause
	}
	der, err := a.client.FetchCert(ctx, o.CertURL, true)
	if err != nil {
		return nil, fmt.Errorf("download certificate: %w", err)
	}
	a.log.Debug("acme: certificate downloaded after polling the finalized order", "after", cause)
	return der, nil
}

// chooseChallenge picks the challenge to fulfil for authz: the first type in
// prefs that the CA offers and a solver handles. Wildcard authorizations
// can only be satisfied with dns-01.
func chooseChallenge(authz *acme.Authorization, prefs []string, solvers map[string]Solver) (*acme.Challenge, error) {
	wildcard := isWildcardAuthz(authz)
	for _, typ := range prefs {
		if _, ok := solvers[typ]; !ok || (wildcard && typ != challengeDNS01) {
			continue
		}
		for _, c := range authz.Challenges {
			if c != nil && c.Type == typ {
				return c, nil
			}
		}
	}
	offered := make([]string, 0, len(authz.Challenges))
	for _, c := range authz.Challenges {
		if c != nil {
			offered = append(offered, c.Type)
		}
	}
	msg := fmt.Sprintf("certs: no usable ACME challenge for %s: CA offers %v, request accepts %v",
		authzName(authz), offered, prefs)
	if wildcard {
		msg += " (wildcards need dns-01)"
	}
	return nil, errors.New(msg)
}

func isWildcardAuthz(authz *acme.Authorization) bool {
	return authz.Wildcard || strings.HasPrefix(authz.Identifier.Value, "*.")
}

// authzDomain is the identifier being validated, without any "*." prefix.
func authzDomain(authz *acme.Authorization) string {
	return strings.TrimPrefix(authz.Identifier.Value, "*.")
}

// authzName names the authorization's identifier for messages, with "*."
// restored for wildcards.
func authzName(authz *acme.Authorization) string {
	if isWildcardAuthz(authz) {
		return "*." + authzDomain(authz)
	}
	return authz.Identifier.Value
}

// asRetryAfter wraps err in a *RetryAfterError if it carries an ACME
// rate-limit problem.
func asRetryAfter(err error) error {
	var ae *acme.Error
	if !errors.As(err, &ae) {
		return err
	}
	after, limited := acme.RateLimit(ae)
	if !limited {
		return err
	}
	return &RetryAfterError{After: max(after, 0), Err: err}
}

// retryBackoff bounds the ACME client's own retries of transient failures.
// Rate-limit responses are not retried here: they surface as a
// *RetryAfterError so the caller schedules the next attempt rather than
// blocking for the CA's (possibly hours-long) Retry-After.
func retryBackoff(n int, _ *http.Request, res *http.Response) time.Duration {
	if n > maxRequestRetries || (res != nil && res.StatusCode == http.StatusTooManyRequests) {
		return 0
	}
	n = max(n, 1)
	d := min(retryBaseDelay<<(n-1), maxRetryDelay)
	return d + mathrand.N(d/2)
}
