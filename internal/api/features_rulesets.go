package api

import (
	"errors"
	"net/http"
	"strings"

	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/model"
)

// rulesetRequest is the body of PUT /zones/{zone_id}/rulesets/{phase}.
type rulesetRequest struct {
	Rules *[]model.Rule `json:"rules"`
}

// rulesetResponse is a ruleset with the analysis of the zone's policy: the
// outcome of a write (PUT), or of the rules as stored (GET).
type rulesetResponse struct {
	*model.Ruleset
	// Warnings are analyzer findings over the zone's compiled policy
	// (duplicate and shadowed rules, over_budget for stored rules over
	// today's cost limits); they never block a write.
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

// warningNotCompiled is the kind of the one warning GET answers when the
// zone's stored configuration does not compile.
const warningNotCompiled = "not_compiled"

// getRuleset answers a phase's ruleset with the warnings over the zone's
// compiled policy and the phase's cost, as a write reports them
// (control.DescribeRuleset): rules stored over today's cost limits show
// their over_budget warnings without a write. If the zone's stored
// configuration does not compile (any part of it: a rule naming a list
// that is gone, a record, a pool), the ruleset is still answered, with its
// version, phase_cost 0 and one not_compiled warning carrying the
// compiler's message: that state stops every publish, and reading the
// rules is how an operator finds and fixes them.
func (s *server) getRuleset(w http.ResponseWriter, r *http.Request) {
	zoneID, phase := r.PathValue("zone_id"), r.PathValue("phase")
	res, err := s.svc.DescribeRuleset(r.Context(), zoneID, phase)
	var ve *model.ValidationError
	if errors.As(err, &ve) {
		rs, gerr := s.svc.GetRuleset(r.Context(), zoneID, phase)
		if gerr != nil {
			s.fail(w, r, gerr)
			return
		}
		writeObject(w, http.StatusOK, rs.Version, rulesetResponse{Ruleset: rs, Warnings: []control.RuleWarning{{
			Kind: warningNotCompiled, Phase: rs.Phase, Message: strings.TrimPrefix(ve.Error(), "validation failed: "),
		}}})
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeObject(w, http.StatusOK, res.Ruleset.Version, rulesetResponse{
		Ruleset: res.Ruleset, Warnings: res.Warnings, PhaseCost: res.PhaseCost,
	})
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
