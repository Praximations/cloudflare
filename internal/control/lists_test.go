package control

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/store"
)

func TestCreateGetLists(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	rev := e.store.Rev()
	res, err := e.svc.CreateList(ctx, &model.List{Name: "bad_ips", Kind: "ip", Items: []string{"192.0.2.9", "192.0.2.1", "192.0.2.9", "::ffff:192.0.2.3"}}, true)
	if err != nil || !res.DryRun || res.Rev != rev || e.store.Rev() != rev {
		t.Fatalf("dry-run create: %+v, %v (rev %d -> %d)", res, err, rev, e.store.Rev())
	}
	if !slices.Equal(res.List.Items, []string{"192.0.2.1", "192.0.2.3", "192.0.2.9"}) {
		t.Errorf("normalised items = %q", res.List.Items)
	}
	if all, _ := e.svc.ListLists(ctx); len(all) != 0 {
		t.Fatal("a dry run stored the list")
	}
	l := e.list(t, "bad_ips", "ip", "192.0.2.1")
	if !strings.HasPrefix(l.ID, model.PrefixList+"_") || l.Version == 0 {
		t.Errorf("list = %+v", l)
	}
	got, err := e.svc.GetList(ctx, l.ID)
	if err != nil || got.Name != "bad_ips" {
		t.Fatalf("GetList = %+v, %v", got, err)
	}
	if _, err := e.svc.CreateList(ctx, &model.List{Name: "bad_ips", Kind: "string"}, false); !errors.Is(err, store.ErrExists) {
		t.Errorf("duplicate name: %v", err)
	}
	if _, err := e.svc.CreateList(ctx, &model.List{Name: "bad_ips", Kind: "string"}, true); !errors.Is(err, store.ErrExists) {
		t.Errorf("duplicate name (dry run): %v", err)
	}
	_, err = e.svc.CreateList(ctx, &model.List{Name: "x", Kind: "ip", Items: []string{"192.0.2.1", "nope"}}, false)
	wantValidation(t, err, "items[1]")
	_, err = e.svc.CreateList(ctx, &model.List{Name: "Bad-Name", Kind: "ip"}, false)
	wantValidation(t, err, "name")
	if _, err := e.svc.GetList(ctx, "ls_missing"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("missing list: %v", err)
	}
}

func TestListInUse(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	a := e.zone(t, "example.com")
	b := e.zone(t, "example.org")
	ips := e.list(t, "office", "ip", "192.0.2.0/24")
	agents := e.list(t, "agents", "string", "evilbot")
	prefix := e.list(t, "office2", "ip", "198.51.100.0/24") // "$office" is a prefix of "$office2"
	e.putRules(t, a.ID, "firewall", fwRule("office-a", "ip.src in $office", "allow"))
	e.putRules(t, b.ID, "access", model.Rule{ID: "office-b", Expression: "ip.src in $office or ip.src in $office2", Action: "allow", Enabled: new(bool)})
	e.putRules(t, b.ID, "firewall", fwRule("agents", "http.user_agent in $agents", "block"))

	// Deleting a list some rule references (in any zone, enabled or not)
	// is a conflict.
	if _, err := e.svc.DeleteList(ctx, ips.ID, 0); !errors.Is(err, ErrInUse) || !strings.Contains(err.Error(), "and 1 other rule(s)") {
		t.Fatalf("delete referenced: %v", err)
	}
	// Updates report the users of every zone and dry-run them.
	ips.Items = []string{"203.0.113.0/24"}
	res, err := e.svc.UpdateList(ctx, ips, false)
	if err != nil {
		t.Fatal(err)
	}
	want := []ListUse{{ZoneID: a.ID, Phase: "firewall", RuleID: "office-a"}, {ZoneID: b.ID, Phase: "access", RuleID: "office-b"}}
	if a.ID > b.ID {
		want[0], want[1] = want[1], want[0]
	}
	if !slices.Equal(res.UsedBy, want) {
		t.Errorf("used_by = %+v, want %+v", res.UsedBy, want)
	}
	if res.List.Version == ips.Version {
		t.Error("version did not change")
	}
	// Stale If-Match.
	stale := *res.List
	stale.Version = ips.Version
	if _, err := e.svc.UpdateList(ctx, &stale, false); !errors.Is(err, store.ErrConflict) {
		t.Errorf("stale update: %v", err)
	}
	// Kind and name are fixed while referenced.
	cur := *res.List
	cur.Kind = "string"
	cur.Items = []string{"x"}
	_, err = e.svc.UpdateList(ctx, &cur, false)
	wantValidation(t, err, "kind")
	cur = *res.List
	cur.Name = "renamed"
	_, err = e.svc.UpdateList(ctx, &cur, false)
	wantValidation(t, err, "cannot rename")
	cur = *res.List
	cur.Name = "agents"
	if _, err := e.svc.UpdateList(ctx, &cur, false); !errors.Is(err, store.ErrExists) {
		t.Errorf("rename onto another list: %v", err)
	}

	// A dry-run update changes nothing.
	rev := e.store.Rev()
	cur = *res.List
	cur.Items = []string{"192.0.2.77"}
	dry, err := e.svc.UpdateList(ctx, &cur, true)
	if err != nil || !dry.DryRun || dry.Rev != rev || e.store.Rev() != rev || len(dry.UsedBy) != 2 {
		t.Fatalf("dry run: %+v, %v", dry, err)
	}
	if got, _ := e.svc.GetList(ctx, ips.ID); !slices.Equal(got.Items, []string{"203.0.113.0/24"}) {
		t.Errorf("dry run changed items to %q", got.Items)
	}

	// An unreferenced list may change kind; the $office2 rule references
	// office2, not office.
	if uses, _ := e.svc.UpdateList(ctx, prefix, true); len(uses.UsedBy) != 1 || uses.UsedBy[0].RuleID != "office-b" {
		t.Errorf("office2 used_by = %+v", uses.UsedBy)
	}
	free := e.list(t, "free", "ip")
	free.Kind = "string"
	free.Items = []string{"a"}
	if _, err := e.svc.UpdateList(ctx, free, false); err != nil {
		t.Errorf("kind change of an unused list: %v", err)
	}
	if _, err := e.svc.DeleteList(ctx, free.ID, free.Version); !errors.Is(err, store.ErrConflict) {
		t.Errorf("stale delete: %v", err)
	}
	if _, err := e.svc.DeleteList(ctx, free.ID, 0); err != nil {
		t.Errorf("delete unused: %v", err)
	}

	// Once the rules go, the list can be deleted.
	if _, err := e.svc.DeleteRuleset(ctx, a.ID, "firewall", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.DeleteList(ctx, ips.ID, 0); !errors.Is(err, ErrInUse) || !strings.Contains(err.Error(), "office-b") {
		t.Fatalf("still referenced by a disabled rule: %v", err)
	}
	if _, err := e.svc.DeleteZone(ctx, b.ID, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.DeleteList(ctx, ips.ID, 0); err != nil {
		t.Errorf("delete after the users went: %v", err)
	}
	_ = agents
}

func TestUpdateListItems(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	z := e.zone(t, "example.com")
	l := e.list(t, "ips", "ip", "192.0.2.1", "192.0.2.2")
	e.putRules(t, z.ID, "firewall", fwRule("r", "ip.src in $ips", "block"))

	res, err := e.svc.UpdateListItems(ctx, l.ID, []string{"198.51.100.0/24", "192.0.2.1"}, []string{"192.0.2.2/32", "203.0.113.9"}, l.Version)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(res.List.Items, []string{"192.0.2.1", "198.51.100.0/24"}) || len(res.UsedBy) != 1 {
		t.Errorf("result = %+v", res)
	}
	if _, err := e.svc.UpdateListItems(ctx, l.ID, []string{"192.0.2.3"}, nil, l.Version); !errors.Is(err, store.ErrConflict) {
		t.Errorf("stale If-Match: %v", err)
	}
	_, err = e.svc.UpdateListItems(ctx, l.ID, nil, nil, 0)
	wantValidation(t, err, "at least one item")
	_, err = e.svc.UpdateListItems(ctx, l.ID, []string{"192.0.2.5"}, []string{"192.0.2.5/32"}, 0)
	wantValidation(t, err, "both added and removed")
	_, err = e.svc.UpdateListItems(ctx, l.ID, []string{"192.0.2.5", "nope"}, nil, 0)
	wantValidation(t, err, "add.items[1]")
	many := make([]string, model.MaxListItemsChange+1)
	for i := range many {
		many[i] = fmt.Sprintf("10.%d.%d.%d", i>>16&255, i>>8&255, i&255)
	}
	_, err = e.svc.UpdateListItems(ctx, l.ID, many, nil, 0)
	wantValidation(t, err, "limit per request")
	if _, err := e.svc.UpdateListItems(ctx, "ls_missing", []string{"192.0.2.1"}, nil, 0); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("missing list: %v", err)
	}
}
