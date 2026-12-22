package api

import (
	"errors"
	"io"
	"net/http"
	"strconv"
)

// featureRoutes registers the security, cache, access and tunnel endpoints
// (features_*.go).
func (s *server) featureRoutes(mux *http.ServeMux) {
	const zone = "/api/v1/zones/{zone_id}"
	s.handle(mux, zone+"/rulesets", methods{"GET": s.listRulesets})
	// POST .../rulesets/test is dispatched by postRuleset: a literal
	// "/rulesets/test" pattern would conflict with "GET .../{phase}".
	s.handle(mux, zone+"/rulesets/{phase}", methods{
		"GET": s.getRuleset, "PUT": s.putRuleset, "DELETE": s.deleteRuleset, "POST": s.postRuleset,
	})

	s.handle(mux, "/api/v1/lists", methods{"GET": s.listLists, "POST": s.createList})
	s.handle(mux, "/api/v1/lists/{list_id}", methods{"GET": s.getList, "PUT": s.putList, "PATCH": s.patchList, "DELETE": s.deleteList})
	s.handle(mux, "/api/v1/lists/{list_id}/items", methods{"POST": s.changeListItems})

	s.handle(mux, zone+"/access", methods{"GET": s.getAccess, "PUT": s.putAccess, "DELETE": s.deleteAccess})
	s.handle(mux, zone+"/service_tokens", methods{"GET": s.listServiceTokens, "POST": s.createServiceToken})
	s.handle(mux, zone+"/service_tokens/{token_id}", methods{"GET": s.getServiceToken, "DELETE": s.deleteServiceToken})
	s.handle(mux, zone+"/service_tokens/{token_id}/rotate", methods{"POST": s.rotateServiceToken})

	s.handle(mux, "/api/v1/tunnels", methods{"GET": s.listTunnels, "POST": s.createTunnel})
	s.handle(mux, "/api/v1/tunnels/{tunnel_id}", methods{"GET": s.getTunnel, "PATCH": s.patchTunnel, "DELETE": s.deleteTunnel})
	s.handle(mux, "/api/v1/tunnels/{tunnel_id}/rotate_secret", methods{"POST": s.rotateTunnelSecret})
	s.handle(mux, "/api/v1/tunnels/{tunnel_id}/end_secret_grace", methods{"POST": s.endTunnelSecretGrace})
	s.handle(mux, "/api/v1/tunnels/{tunnel_id}/keys", methods{"GET": s.listTunnelKeys, "POST": s.addTunnelKey})
	s.handle(mux, "/api/v1/tunnels/{tunnel_id}/keys/{key_id}", methods{"GET": s.getTunnelKey, "DELETE": s.deleteTunnelKey})

	s.handle(mux, zone+"/purge_cache", methods{"POST": s.purgeCache})
	s.handle(mux, "/api/v1/managed_rulesets", methods{"GET": s.listManagedRulesets})
}

// Request body limits of feature endpoints that carry more than the
// default 1 MiB.
const (
	maxRulesetBody = 4 << 20  // 200 rules of up to 4 KiB expressions
	maxListBody    = 12 << 20 // a list of up to model.MaxListBytes of items
)

// decodeJSONLimit is decodeJSON with a body limit of limit bytes.
func decodeJSONLimit(w http.ResponseWriter, r *http.Request, limit int64, v any) error {
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return &requestError{status: http.StatusRequestEntityTooLarge, code: "too_large", msg: "the request body exceeds " + strconv.FormatInt(limit>>20, 10) + " MiB"}
		}
		return badRequest("reading the request body failed")
	}
	return decodeStrict(b, v)
}

// dryRun parses the dry_run query parameter (C12 automation semantics:
// validate and compile, commit nothing).
func dryRun(r *http.Request) (bool, error) {
	v := r.URL.Query().Get("dry_run")
	if v == "" {
		return false, nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return false, badRequest("dry_run must be true or false")
	}
	return b, nil
}
