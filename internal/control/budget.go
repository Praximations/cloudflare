package control

import (
	"fmt"
	"slices"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/rollout"
)

// Change budget (capability map C12; O9; replay R3c). The guard compares
// each candidate with the stable revision only, so deletions paced one
// rollout apart pass it one by one. The rollout manager therefore keeps a
// rollout.Budget: the item counts of the stable revisions of the last
// rollout.Limits.BudgetWindow (Options.RolloutLimits; default 1h, negative
// disables it), and assessLocked holds a candidate that would leave a
// section more than MaxShrinkPercent below the most items it had in that
// window, or empty it (rules budget_shrink and budget_emptied; see
// internal/rollout/budget.go for the semantics and the defaults).
//
//   - Every stable revision whose config is known is recorded when it
//     becomes stable (syncRolloutLocked), with the control plane's clock,
//     and with the members of zones, lists, tunnels and edge addresses it
//     removed from the stable revision before it, by name, so that
//     deletions interleaved with additions of other objects count.
//   - A hold by the budget is sticky: proposing a candidate with budget
//     violations stops the window from sliding until a revision becomes
//     stable (noteBudgetHoldLocked), so the hold does not expire with the
//     window and let the next unrelated write roll the held change out.
//   - Approving a held candidate (ApproveRollout, or the latest revision
//     during a seed hold) accepts what it changed: once it is stable, the
//     budget counts from it.
//   - The budget applies in every lane, as the guard does: a violation
//     holds a candidate of the immediate lane too.
//   - The preview (POST /config/preview) reports the budget's violations
//     with the guard's, and the status and the preview show what the budget
//     counts (RolloutState.Budget).
//   - Restarts: the history is saved in the rollout state file with the
//     stable revision and read back with it (a file that fails its checks is
//     not used at all, nor is its budget). Without a state file, or with
//     one that cannot be used, a restart starts the budget afresh from the
//     stable revision it decides: the budget is only as durable as the
//     state file (as is the stable revision's config).

// RolloutBudget is the change budget as the rollout status and the preview
// show it.
type RolloutBudget struct {
	// Window is rollout.Limits.BudgetWindow.
	Window string `json:"window"`
	rollout.BudgetView
}

// budgetLocked returns the budget for CheckWithBudget: nil when disabled.
func (r *rolloutManager) budgetLocked() *rollout.Budget {
	if r.budgetWindow <= 0 {
		return nil
	}
	return r.budget
}

// noteBudgetLocked records the stable revision in the budget once it is
// known (a no-op while it is the one recorded last). prev is the stable
// config before the change that may have made it stable (nil: unknown), so
// that the budget counts what it removed by identity.
func (s *Service) noteBudgetLocked(prev *edgeconfig.Config) {
	r := s.rollout
	if r.budgetWindow <= 0 || r.stable == nil {
		return
	}
	if r.budget.Stable(r.stable, prev, s.now(), r.budgetWindow) {
		r.budgetGen++
	}
}

// noteBudgetHoldLocked makes a hold of candidate next by the change budget
// sticky (rollout.Budget.Hold): until a revision becomes stable, the
// budget's window stops sliding, so the next unrelated write, which still
// carries the held change, is held too however late it comes. A
// candidate held only by other rules pins nothing.
func (s *Service) noteBudgetHoldLocked(next *edgeconfig.Config, vs []rollout.Violation) {
	r := s.rollout
	if r.budgetWindow <= 0 || !slices.ContainsFunc(vs, rollout.Violation.IsBudget) {
		return
	}
	if r.budget.Hold(s.now()) {
		r.budgetGen++
		s.log.Warn("rollout: the change budget held a candidate; its window stops sliding until a revision is stable (approve it or revert the change)",
			"rev", next.Rev)
	}
}

// budgetViewLocked returns what the budget counts now (nil when disabled).
func (s *Service) budgetViewLocked() *RolloutBudget {
	r := s.rollout
	if r.budgetWindow <= 0 {
		return nil
	}
	return &RolloutBudget{Window: r.budgetWindow.String(), BudgetView: r.budget.View(s.now(), r.budgetWindow)}
}

// restoreBudgetLocked takes the budget's history from the state file f,
// which loadRolloutFileLocked checked (epoch, store, signature). A budget
// that fails its own checks is not used: the budget then starts from the
// stable revision, and the reason is logged and shown as the status's
// persist_error until the next successful write.
func (s *Service) restoreBudgetLocked(f *rolloutFile) {
	r := s.rollout
	if r.budgetWindow <= 0 || f.Budget == nil {
		return
	}
	b, err := rollout.RestoreBudget(*f.Budget)
	if err == nil {
		if epoch, last := b.Last(); last != 0 && (epoch != f.Epoch || last > f.Stable) {
			err = fmt.Errorf("its last revision %s/%d is not the stable revision's history (%s/%d)", epoch, last, f.Epoch, f.Stable)
		}
	}
	if err != nil {
		s.log.Error("rollout: the saved change budget is unusable; the budget starts from the stable revision", "file", r.file, "err", err)
		r.persistErr = truncate(fmt.Sprintf("control: rollout state %s: change budget: %v", r.file, err), maxLastErrorLen)
		return
	}
	r.budget = b
	_, last := b.Last()
	s.log.Info("rollout: restored the change budget", "revisions", len(f.Budget.Entries), "last", last)
}
