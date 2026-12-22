// Package api is the control plane's REST API (/api/v1, ARCHITECTURE.md §7).
// Handlers decode requests, call control.Service and encode responses; all
// rules live in the control package.
//
// Conventions: single objects are returned bare with an ETag carrying their
// version; lists are {"items":[...],"next_cursor":""}; errors are
// {"error":{"code","message","details":[{field,message}]}}; If-Match makes
// PUT, PATCH and DELETE conditional; every write returns X-Config-Revision,
// the store revision to pass to GET /api/v1/config/status?wait_rev=N.
package api

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/tlskex"
)

// Options configures the handler returned by New.
type Options struct {
	// Service implements the API. Required.
	Service *control.Service
	// Hub, if set, serves edges at /edge/v1/ (its own edge token applies).
	Hub *configsync.Hub
	// Tokens are the admin bearer tokens accepted on /api, each with the
	// admin role and named "token:<index>". Empty strings are ignored. With
	// neither Tokens nor TokenStore, every /api request is rejected with
	// 401.
	Tokens []string
	// TokenStore, if set, also authenticates /api requests: scoped,
	// expiring tokens from token files (tokens.go). Both are accepted when
	// both are set.
	TokenStore *TokenStore
	// Audit, if set, records every change, authentication failure,
	// enrollment, rotation and token reload (audit.go). nil disables
	// auditing (tests, embedded uses); `platform control` always sets it.
	Audit *AuditLog
	// Logger receives one access log line per request. Default
	// slog.Default().
	Logger *slog.Logger
	// TLSKex is the control plane's key-exchange monitor, served by GET
	// /api/v1/tls (tls.go). nil: that endpoint answers 404.
	TLSKex *tlskex.Monitor
}

// Principal identifies the caller of an authenticated request: the token
// that matched, its role and its zones (auth.go).
type Principal struct {
	// Name is the token's name: "token:<index>" for a legacy token (an
	// Options.Tokens entry, or a legacy token file at that index).
	Name string
	// Role is what the token may do.
	Role Role
	// Zones, when set, limit the token to these zone IDs.
	Zones []string
}

type principalKey struct{}

// PrincipalFromContext returns the principal of an authenticated request.
func PrincipalFromContext(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(principalKey{}).(Principal)
	return p, ok
}

// server holds the handlers' dependencies.
type server struct {
	svc    *control.Service
	tokens [][sha256.Size]byte
	log    *slog.Logger
	store  *TokenStore     // nil: Options.Tokens only
	audit  *AuditLog       // nil: no audit
	kex    *tlskex.Monitor // nil: GET /api/v1/tls answers 404 (tls.go)
	// registered lists every "METHOD PATTERN" handle registered, for the
	// permission table's test.
	registered []string
}

// New returns the HTTP handler of the control plane: the REST API under
// /api/v1/ (bearer token required), GET /healthz (no authentication), if
// Options.Hub is set, the Hub's edge endpoints under /edge/v1/ (poll and
// feed), and the edge enrollment endpoints /edge/v1/enroll and
// /edge/v1/rotate (fleet_edge.go; join and node tokens, no admin token).
func New(o Options) http.Handler {
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	s := &server{svc: o.Service, log: o.Logger.With("component", "api"), store: o.TokenStore, audit: o.Audit}
	s.kex = o.TLSKex
	if o.TokenStore != nil && o.Audit != nil {
		o.TokenStore.audit.Store(o.Audit)
	}
	for _, t := range o.Tokens {
		if t != "" {
			s.tokens = append(s.tokens, sha256.Sum256([]byte(t)))
		}
	}
	apiMux := http.NewServeMux()
	s.routes(apiMux)

	root := http.NewServeMux()
	root.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	var apiHandler http.Handler = apiMux
	if o.Service == nil {
		apiHandler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			writeError(w, http.StatusServiceUnavailable, "unavailable", "the control service is not configured", nil)
		})
	}
	root.Handle("/api/", s.authenticate(apiHandler))
	if o.Hub != nil {
		root.Handle("/edge/v1/", o.Hub.Handler())
	}
	s.edgeRoutes(root)
	return s.accessLog(root)
}

// methods maps HTTP methods to the handlers of one path.
type methods map[string]http.HandlerFunc

// routes registers every /api/v1 endpoint.
func (s *server) routes(mux *http.ServeMux) {
	const zone = "/api/v1/zones/{zone_id}"
	s.handle(mux, "/api/v1/zones", methods{"GET": s.listZones, "POST": s.createZone})
	s.handle(mux, zone, methods{"GET": s.getZone, "DELETE": s.deleteZone})
	s.handle(mux, zone+"/settings", methods{"PATCH": s.patchZoneSettings})
	s.handle(mux, zone+"/activation_check", methods{"POST": s.checkActivation})
	s.handle(mux, zone+"/activate", methods{"POST": s.activateZone})

	s.handle(mux, zone+"/dns_records", methods{"GET": s.listRecords, "POST": s.createRecord})
	s.handle(mux, zone+"/dns_records/{record_id}", methods{
		"GET": s.getRecord, "PUT": s.putRecord, "PATCH": s.patchRecord, "DELETE": s.deleteRecord,
	})

	s.handle(mux, zone+"/routes", methods{"GET": s.listRoutes, "POST": s.createRoute})
	s.handle(mux, zone+"/routes/{route_id}", methods{"GET": s.getRoute, "PUT": s.putRoute, "DELETE": s.deleteRoute})

	s.handle(mux, "/api/v1/pools", methods{"GET": s.listPools, "POST": s.createPool})
	s.handle(mux, "/api/v1/pools/{pool_id}", methods{"GET": s.getPool, "PUT": s.putPool, "PATCH": s.patchPool, "DELETE": s.deletePool})
	s.handle(mux, "/api/v1/pools/{pool_id}/health", methods{"GET": s.poolHealth})

	s.handle(mux, zone+"/certificates", methods{"GET": s.listCerts, "POST": s.createCert})
	s.handle(mux, zone+"/certificates/{cert_id}", methods{"GET": s.getCert, "DELETE": s.deleteCert})
	s.handle(mux, zone+"/certificates/{cert_id}/renew", methods{"POST": s.renewCert})
	s.handle(mux, "/api/v1/dev_ca", methods{"GET": s.devCA})

	s.handle(mux, "/api/v1/config/status", methods{"GET": s.configStatus})
	s.handle(mux, "/api/v1/tls", methods{"GET": s.getTLS}) // tls.go
	// The crypto inventory (crypto.go).
	s.handle(mux, "/api/v1/crypto", methods{"GET": s.getCrypto})

	// Feature groups register their endpoints in their own files.
	s.fleetRoutes(mux)
	s.featureRoutes(mux)
	s.rolloutRoutes(mux)
	s.analyticsRoutes(mux)
	s.secretRoutes(mux) // secrets.go

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusNotFound, "not_found", "no such endpoint: "+r.URL.Path, nil)
	})
}

// handle registers ms for pattern, plus a fallback that answers every
// other method with a JSON 405 and an Allow header.
func (s *server) handle(mux *http.ServeMux, pattern string, ms methods) {
	allowed := make([]string, 0, len(ms)+1)
	for m, h := range ms {
		mux.HandleFunc(m+" "+pattern, s.guard(m, pattern, h))
		allowed = append(allowed, m)
		if m == http.MethodGet {
			allowed = append(allowed, http.MethodHead)
		}
	}
	slices.Sort(allowed)
	allow := strings.Join(allowed, ", ")
	mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Allow", allow)
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method "+r.Method+" is not allowed here", nil)
	})
}

// authenticate requires a valid admin bearer token and stores the
// Principal in the request context. A missing, unknown or expired token is
// 401 (code "token_expired" for an expired one) and an audited
// authentication failure.
func (s *server) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, res := s.principal(r)
		if res == authOK {
			noteAccess(r, p.Name, p.Role)
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), principalKey{}, p)))
			return
		}
		noteAccess(r, p.Name, p.Role)
		s.auditAuthFailure(w, r, p, http.StatusUnauthorized, string(res))
		if res == authExpired {
			w.Header().Set("WWW-Authenticate", `Bearer realm="api", error="invalid_token"`)
			writeError(w, http.StatusUnauthorized, "token_expired", "the token has expired", nil)
			return
		}
		w.Header().Set("WWW-Authenticate", `Bearer realm="api"`)
		writeError(w, http.StatusUnauthorized, "unauthorized", "a valid bearer token is required", nil)
	})
}

// authResult is the outcome of principal; a failure's value is the
// reason written to the audit log.
type authResult string

const (
	authOK      authResult = ""
	authMissing authResult = "missing_token"
	authInvalid authResult = "invalid_token"
	authExpired authResult = "token_expired"
)

// principal checks the Authorization header against every admin token:
// Options.Tokens and the TokenStore's. Tokens are compared as SHA-256
// digests in constant time, and every token is compared, so timing reveals
// neither the token nor which one matched. An expired token's Principal is
// returned with authExpired.
func (s *server) principal(r *http.Request) (Principal, authResult) {
	scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" {
		return Principal{}, authMissing
	}
	sum := sha256.Sum256([]byte(token))
	match := -1
	for i := range s.tokens {
		if subtle.ConstantTimeCompare(sum[:], s.tokens[i][:]) == 1 && match < 0 {
			match = i
		}
	}
	var (
		spec  TokenSpec
		found bool
	)
	if s.store != nil {
		spec, found = s.store.lookupSum(sum)
	}
	switch {
	case match >= 0:
		return Principal{Name: "token:" + strconv.Itoa(match), Role: RoleAdmin}, authOK
	case !found:
		return Principal{}, authInvalid
	}
	p := Principal{Name: spec.Name, Role: spec.Role, Zones: spec.Zones}
	if s.store.Expired(spec) {
		return p, authExpired
	}
	s.store.noteUse(spec, s.store.now())
	return p, authOK
}

// accessNote carries the caller of a request to its access log line.
type accessNote struct {
	principal string
	role      Role
}

type accessNoteKey struct{}

// noteAccess records the caller for the access log line of r.
func noteAccess(r *http.Request, principal string, role Role) {
	if n, ok := r.Context().Value(accessNoteKey{}).(*accessNote); ok {
		n.principal, n.role = principal, role
	}
}

// accessLog writes one log line per request. Edge polls and health checks
// are logged at debug level, since they are frequent and routine.
func (s *server) accessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		note := &accessNote{}
		r = r.WithContext(context.WithValue(r.Context(), accessNoteKey{}, note))
		next.ServeHTTP(rec, r)
		level := slog.LevelInfo
		if strings.HasPrefix(r.URL.Path, "/edge/") || r.URL.Path == "/healthz" {
			level = slog.LevelDebug
		}
		s.log.Log(r.Context(), level, "http request",
			"method", r.Method,
			"path", r.URL.Path,
			"status", rec.status,
			"bytes", rec.bytes,
			"duration", time.Since(start),
			"remote", r.RemoteAddr,
			"principal", note.principal,
			"role", string(note.role),
			"request_id", rec.Header().Get("X-Request-ID"),
		)
	})
}

// statusRecorder captures the status code and body size of a response.
type statusRecorder struct {
	http.ResponseWriter
	status int
	bytes  int64
	wrote  bool
}

func (r *statusRecorder) WriteHeader(code int) {
	if !r.wrote {
		r.status, r.wrote = code, true
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Write(b []byte) (int, error) {
	r.wrote = true
	n, err := r.ResponseWriter.Write(b)
	r.bytes += int64(n)
	return n, err
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }
