package control

import (
	"context"
	"errors"
	"testing"

	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/policy"
	"github.com/Praximations/cloudflare/internal/store"
)

// storeRules writes a phase's rules straight to the store, as an earlier
// version admitted them (today's write limits are not applied).
func (e *testEnv) storeRules(t *testing.T, zoneID, phase string, rules ...model.Rule) {
	t.Helper()
	if _, err := e.store.Update(context.Background(), func(tx store.Tx) error {
		rs := &model.Ruleset{ZoneID: zoneID, Phase: phase, Rules: rules}
		rs.Normalize()
		rs.Meta = model.Meta{ID: model.NewID(model.PrefixRuleset)}
		if err := store.Create(tx, model.KindRuleset, rs); err != nil {
			return err
		}
		z, err := getZone(tx, zoneID)
		if err != nil {
			return err
		}
		return touchZone(tx, z)
	}); err != nil {
		t.Fatal(err)
	}
}

// TestListWritesWithStoredOverLimitRules: rules stored over today's write
// limits (admitted by an earlier version, published as stored) neither
// block a list write nor count as users of a list they do not reference.
//   - A list referenced by such a rule takes item writes (this already
//     held: the dry run compiles the zone as stored); the rule is listed as
//     its user, and the list cannot be deleted from under it.
//   - A rule that only mentions "$name" (in a string) does not reference
//     the list. listUses compiled it with today's write limits, where the
//     large regex fails, and a rule that fails to compile counts as a user,
//     so the list could not be deleted, renamed or change kind. It now
//     compiles stored rules as the publisher does (policy.Options.Stored).
func TestListWritesWithStoredOverLimitRules(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.run(t)
	z := e.zone(t, "example.com")
	office := e.list(t, "office", "ip", "192.0.2.0/24")
	other := e.list(t, "agents", "string", "evilbot")
	// Over the cost limit (refused by a ruleset write, compiles), and over
	// the regex size limit (32,002 instructions: refused by
	// policy.Compile itself, unless the rule is stored).
	const costly = `http.uri matches "(.*a){30}x"`
	if prog, err := policy.Compile(costly, policy.Options{}); err != nil || prog.Cost() <= policy.MaxRuleCost {
		t.Fatalf("the costly match must compile over the tenant limit: %v", err)
	}
	const bigRegex = `http.host matches "(abcdefghijklmnopqrstuvwxyz0123){1000}"`
	if _, err := policy.Compile(bigRegex, policy.Options{}); err == nil {
		t.Fatal("the large regex must be refused to a write")
	}
	if _, err := policy.Compile(bigRegex, policy.Options{Stored: true}); err != nil {
		t.Fatalf("the large regex must compile as stored: %v", err)
	}
	uses := fwRule("uses", `ip.src in $office and `+costly, "block")
	usesBig := fwRule("uses-big", `ip.src in $office and `+bigRegex, "log")
	mentions := fwRule("mentions", `http.user_agent == "$agents" and `+bigRegex, "log")
	e.storeRules(t, z.ID, policy.PhaseFirewall, uses, usesBig, mentions)
	e.waitPublished(t, e.store.Rev())

	// An item write to the list the over-limit rule references.
	res, err := e.svc.UpdateListItems(ctx, office.ID, []string{"198.51.100.7"}, nil, 0)
	if err != nil {
		t.Fatalf("adding an item to a list a stored over-limit rule references: %v", err)
	}
	if len(res.UsedBy) != 2 || res.UsedBy[0].RuleID != "uses" || res.UsedBy[1].RuleID != "uses-big" {
		t.Errorf("used by %+v, want rules uses and uses-big", res.UsedBy)
	}
	e.waitPublished(t, res.Rev)
	if _, err := e.svc.DeleteList(ctx, office.ID, 0); !errors.Is(err, ErrInUse) {
		t.Errorf("deleting the list from under the stored rule: %v, want ErrInUse", err)
	}

	// The list the rule only mentions in a string is not in use.
	res, err = e.svc.UpdateListItems(ctx, other.ID, []string{"badbot"}, nil, 0)
	if err != nil {
		t.Fatalf("adding an item: %v", err)
	}
	if len(res.UsedBy) != 0 {
		t.Errorf("list agents used by %+v, want none: rule mentions only names it in a string", res.UsedBy)
	}
	renamed := *res.List
	renamed.Name, renamed.Version = "agents2", 0
	if _, err := e.svc.UpdateList(ctx, &renamed, false); err != nil {
		t.Errorf("renaming a list no rule references: %v", err)
	}
	if _, err := e.svc.DeleteList(ctx, other.ID, 0); err != nil {
		t.Errorf("deleting a list no rule references: %v", err)
	}
}
