package api

import (
	"net/http"

	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/model"
)

// rulesetRequest is the body of PUT /zones/{zone_id}/rulesets/{phase}.
type rulesetRequest struct {
	Rules *[]model.Rule `json:"rules"`
}

// rulesetResponse is a ruleset with the outcome of its write.
type rulesetResponse struct {
	*model.Ruleset
	// Warnings are analyzer findings over the zone's compiled policy
	// (duplicate and shadowed rules); they never block a write.
	Warnings  []control.RuleWarning `json:"warnings"`
	PhaseCost int                   `json:"phase_cost"`
	DryRun    bool                  `json:"dry_run,omitempty"`
}

func (s *server) listRulesets(w http.ResponseWriter, r *http.Request) {
	out, err := s.svc.ListRulesets(r.Context(), r.PathValue("zone_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeList(w, out)
}

func (s *server) getRuleset(w http.ResponseWriter, r *http.Request) {
	rs, err := s.svc.GetRuleset(r.Context(), r.PathValue("zone_id"), r.PathValue("phase"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeObject(w, http.StatusOK, rs.Version, rs)
}

// putRuleset replaces a phase's rules. ?dry_run=true validates and
// compiles without committing; the response then carries the current
// revision.
func (s *server) putRuleset(w http.ResponseWriter, r *http.Request) {
	want, err := ifMatch(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	dry, err := dryRun(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var req rulesetRequest
	if err := decodeJSONLimit(w, r, maxRulesetBody, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	if req.Rules == nil {
		s.fail(w, r, model.Invalid("rules", "required (an empty list removes every rule of the phase)"))
		return
	}
	res, err := s.svc.PutRuleset(r.Context(), r.PathValue("zone_id"), r.PathValue("phase"), *req.Rules, want, dry)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	status := http.StatusOK
	if res.Created && !res.DryRun {
		status = http.StatusCreated
	}
	setRevision(w, res.Rev)
	writeObject(w, status, res.Ruleset.Version, rulesetResponse{
		Ruleset: res.Ruleset, Warnings: res.Warnings, PhaseCost: res.PhaseCost, DryRun: res.DryRun,
	})
}

func (s *server) deleteRuleset(w http.ResponseWriter, r *http.Request) {
	want, err := ifMatch(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	rev, err := s.svc.DeleteRuleset(r.Context(), r.PathValue("zone_id"), r.PathValue("phase"), want)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	deleted(w, rev)
}

// postRuleset serves POST /zones/{zone_id}/rulesets/test; POST on a phase
// is not allowed.
func (s *server) postRuleset(w http.ResponseWriter, r *http.Request) {
	if r.PathValue("phase") != "test" {
		w.Header().Set("Allow", "DELETE, GET, HEAD, PUT")
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method POST is not allowed here", nil)
		return
	}
	var req control.RuleTestRequest
	if err := decodeJSON(w, r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	res, err := s.svc.TestRules(r.Context(), r.PathValue("zone_id"), req)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *server) listManagedRulesets(w http.ResponseWriter, r *http.Request) {
	out, err := s.svc.ManagedRulesets(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeList(w, out)
}
