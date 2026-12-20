package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/policy"
	"github.com/Praximations/cloudflare/internal/store"
)

// scoped is the context of a call made for a zone-scoped token.
var scoped = WithZoneScope(context.Background())

// sorted returns ids sorted (as sharing stores zone IDs).
func sorted(ids ...string) []string {
	slices.Sort(ids)
	return ids
}

// errText returns err's text ("" for nil).
func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// TestScopedRuleWriteUnsharedListAsUnknown: a zone-scoped rule write that
// names a list not shared with the zone fails exactly as one naming a list
// that does not exist (the existence oracle by name). Shared with the
// zone, or with every zone, it is accepted; an unlimited call is not
// affected; a new list is shared with no zone.
func TestScopedRuleWriteUnsharedListAsUnknown(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	za, zb := e.zone(t, "a.test"), e.zone(t, "b.test")
	rule := fwRule("office", "ip.src in $office", "block")

	_, errMissing := e.svc.PutRuleset(scoped, za.ID, policy.PhaseFirewall, []model.Rule{rule}, 0, false)
	wantValidation(t, errMissing, "unknown list $office")
	office := e.list(t, "office", model.ListKindIP, "203.0.113.0/24")
	if office.Zones == nil || len(office.Zones) != 0 {
		t.Fatalf("a new list is shared with %#v, want no zone ([])", office.Zones)
	}
	_, errUnshared := e.svc.PutRuleset(scoped, za.ID, policy.PhaseFirewall, []model.Rule{rule}, 0, false)
	if errText(errUnshared) != errText(errMissing) {
		t.Fatalf("unshared list: %q\nmissing list: %q\nwant the same answer", errUnshared, errMissing)
	}
	// Dry runs too.
	_, errDry := e.svc.PutRuleset(scoped, za.ID, policy.PhaseFirewall, []model.Rule{rule}, 0, true)
	if errText(errDry) != errText(errMissing) {
		t.Fatalf("dry run: %q, want %q", errDry, errMissing)
	}

	// Shared with zone A: A's scoped writes may use it, B's may not.
	res, err := e.svc.SetListSharing(ctx, office.ID, []string{za.ID}, 0)
	if err != nil || !slices.Equal(res.List.Zones, []string{za.ID}) || res.List.Version != office.Version+1 {
		t.Fatalf("SetListSharing: %+v, %v", res, err)
	}
	if _, err := e.svc.PutRuleset(scoped, za.ID, policy.PhaseFirewall, []model.Rule{rule}, 0, false); err != nil {
		t.Fatalf("zone A, list shared with A: %v", err)
	}
	if _, err := e.svc.PutRuleset(scoped, zb.ID, policy.PhaseFirewall, []model.Rule{rule}, 0, false); err == nil || !strings.Contains(err.Error(), "unknown list $office") {
		t.Fatalf("zone B, list shared with A only: %v", err)
	}
	// An unlimited call is not limited.
	if _, err := e.svc.PutRuleset(ctx, zb.ID, policy.PhaseFirewall, []model.Rule{rule}, 0, false); err != nil {
		t.Fatalf("unlimited call, zone B: %v", err)
	}
	// Every zone.
	if _, err := e.svc.SetListSharing(ctx, office.ID, []string{model.ShareAllZones}, 0); err != nil {
		t.Fatal(err)
	}
	zc := e.zone(t, "c.test") // created after the sharing
	if _, err := e.svc.PutRuleset(scoped, zc.ID, policy.PhaseFirewall, []model.Rule{rule}, 0, false); err != nil {
		t.Fatalf("zone C, list shared with every zone: %v", err)
	}
}

// TestUnshareRefusedWhileReferenced: a list or pool cannot be unshared
// from a zone whose stored rules or routes use it (409 in_use naming the
// zones); a zone that uses it without being shared with it (an unlimited
// token's rule) does not block; deleting an unreferenced unshared list
// works, so a zone-scoped token can no longer pin one.
func TestUnshareRefusedWhileReferenced(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	za, zb := e.zone(t, "a.test"), e.zone(t, "b.test")
	office := e.list(t, "office", model.ListKindIP, "203.0.113.0/24")
	if _, err := e.svc.SetListSharing(ctx, office.ID, []string{za.ID, zb.ID}, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.PutRuleset(scoped, za.ID, policy.PhaseFirewall, []model.Rule{fwRule("office", "ip.src in $office", "block")}, 0, false); err != nil {
		t.Fatal(err)
	}
	_, err := e.svc.SetListSharing(ctx, office.ID, []string{zb.ID}, 0)
	if !errors.Is(err, ErrInUse) || !strings.Contains(err.Error(), za.ID+" (a.test)") || strings.Contains(err.Error(), zb.ID) {
		t.Fatalf("unsharing zone A, which references the list: %v; want ErrInUse naming zone A only", err)
	}
	if _, err := e.svc.SetListSharing(ctx, office.ID, []string{}, 0); !errors.Is(err, ErrInUse) {
		t.Fatalf("unsharing every zone: %v", err)
	}
	// PUT without zones keeps the sharing; with zones it is checked alike.
	upd, err := e.svc.UpdateList(ctx, &model.List{Meta: model.Meta{ID: office.ID}, Name: "office", Kind: "ip", Items: []string{"203.0.113.0/24", "192.0.2.1"}}, false)
	if err != nil || !slices.Equal(upd.List.Zones, sorted(za.ID, zb.ID)) {
		t.Fatalf("UpdateList without zones: %+v, %v", upd, err)
	}
	if _, err := e.svc.UpdateList(ctx, &model.List{Meta: model.Meta{ID: office.ID}, Name: "office", Kind: "ip", Zones: []string{zb.ID}}, false); !errors.Is(err, ErrInUse) {
		t.Fatalf("UpdateList unsharing zone A: %v", err)
	}
	// Zone B references nothing: it may be unshared.
	if res, err := e.svc.SetListSharing(ctx, office.ID, []string{za.ID}, 0); err != nil || !slices.Equal(res.List.Zones, []string{za.ID}) {
		t.Fatalf("unsharing zone B: %+v, %v", res, err)
	}
	// An unlimited token's rule in zone B does not block an unsharing it
	// was never shared for, nor make the list visible to zone B.
	if _, err := e.svc.PutRuleset(ctx, zb.ID, policy.PhaseFirewall, []model.Rule{fwRule("b-office", "ip.src in $office", "log")}, 0, false); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.SetListSharing(ctx, office.ID, []string{za.ID}, 0); err != nil {
		t.Fatalf("resharing as is: %v", err)
	}
	// Unknown zones are refused; a malformed value too.
	if _, err := e.svc.SetListSharing(ctx, office.ID, []string{za.ID, "zn_doesnotexist"}, 0); err == nil || !strings.Contains(err.Error(), `unknown zone "zn_doesnotexist"`) {
		t.Fatalf("unknown zone: %v", err)
	}
	for _, bad := range [][]string{nil, {"*", za.ID}, {"a.test"}} {
		if _, err := e.svc.SetListSharing(ctx, office.ID, bad, 0); err == nil {
			t.Errorf("SetListSharing(%q): no error", bad)
		}
	}
	if _, err := e.svc.SetListSharing(ctx, office.ID, []string{za.ID}, office.Version); !errors.Is(err, store.ErrConflict) {
		t.Errorf("stale version: %v", err)
	}

	// A list no zone may use is not pinned: deleting it works.
	spare := e.list(t, "spare", model.ListKindIP, "198.51.100.0/24")
	if _, err := e.svc.PutRuleset(scoped, za.ID, policy.PhaseFirewall, []model.Rule{fwRule("office", "ip.src in $office", "block"), fwRule("spare", "ip.src in $spare", "block")}, 0, false); err == nil {
		t.Fatal("zone A referenced an unshared list")
	}
	if _, err := e.svc.DeleteList(ctx, spare.ID, 0); err != nil {
		t.Fatalf("deleting an unshared list: %v", err)
	}
}

// TestScopedRoutesUnsharedPoolAsUnknown: a zone-scoped route write naming a
// pool not shared with the zone fails exactly as one naming a pool that
// does not exist; the pools the updated route already uses are kept;
// unsharing a pool a zone's routes use is refused.
func TestScopedRoutesUnsharedPoolAsUnknown(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	za, zb := e.zone(t, "a.test"), e.zone(t, "b.test")
	web := e.pool(t, "web", "192.0.2.80")
	if web.Zones == nil || len(web.Zones) != 0 {
		t.Fatalf("a new pool is shared with %#v, want no zone ([])", web.Zones)
	}
	gone := e.pool(t, "gone", "192.0.2.81")
	route := func(pools ...string) *model.Route { return &model.Route{Host: "www.a.test", Pools: pools} }

	_, _, errUnshared := e.svc.CreateRoute(scoped, za.ID, route(gone.ID))
	if _, err := e.svc.DeletePool(ctx, gone.ID, 0); err != nil {
		t.Fatalf("deleting an unshared pool: %v", err)
	}
	_, _, errMissing := e.svc.CreateRoute(scoped, za.ID, route(gone.ID))
	wantValidation(t, errMissing, "unknown pool")
	if errText(errUnshared) != errText(errMissing) {
		t.Fatalf("unshared pool: %q\nmissing pool: %q\nwant the same answer", errUnshared, errMissing)
	}

	// Shared with A.
	p, _, err := e.svc.SetPoolSharing(ctx, web.ID, []string{za.ID}, 0)
	if err != nil || !slices.Equal(p.Zones, []string{za.ID}) {
		t.Fatalf("SetPoolSharing: %+v, %v", p, err)
	}
	rt, _, err := e.svc.CreateRoute(scoped, za.ID, route(web.ID))
	if err != nil {
		t.Fatalf("route with a pool shared with the zone: %v", err)
	}
	if _, _, err := e.svc.CreateRoute(scoped, zb.ID, &model.Route{Host: "www.b.test", Pools: []string{web.ID}}); err == nil || !strings.Contains(err.Error(), "unknown pool") {
		t.Fatalf("zone B, pool shared with A only: %v", err)
	}
	if _, _, err := e.svc.SetPoolSharing(ctx, web.ID, []string{}, 0); !errors.Is(err, ErrInUse) || !strings.Contains(err.Error(), za.ID+" (a.test)") {
		t.Fatalf("unsharing a pool zone A's route uses: %v", err)
	}
	if _, err := e.svc.DeletePool(ctx, web.ID, 0); !errors.Is(err, ErrInUse) {
		t.Fatalf("deleting a used pool: %v", err)
	}

	// An unlimited call adds an unshared pool to the route; the zone's
	// token may keep it, not add another.
	api := e.pool(t, "api", "192.0.2.82")
	other := e.pool(t, "other", "192.0.2.83")
	upd := *rt
	upd.Pools = []string{web.ID, api.ID}
	if _, _, err := e.svc.UpdateRoute(ctx, za.ID, &upd); err != nil {
		t.Fatalf("unlimited route update: %v", err)
	}
	upd.Pools, upd.PathPrefix, upd.Version = []string{api.ID, web.ID}, "/v2", 0
	if _, _, err := e.svc.UpdateRoute(scoped, za.ID, &upd); err != nil {
		t.Fatalf("scoped update keeping the route's pools: %v", err)
	}
	upd.Pools = []string{api.ID, web.ID, other.ID}
	if _, _, err := e.svc.UpdateRoute(scoped, za.ID, &upd); err == nil || !strings.Contains(err.Error(), `unknown pool "`+other.ID+`"`) {
		t.Fatalf("scoped update adding an unshared pool: %v", err)
	}
	// PUT without zones keeps the sharing.
	full, err := e.svc.GetPool(ctx, web.ID)
	if err != nil {
		t.Fatal(err)
	}
	full.Zones, full.Version = nil, 0
	if out, _, err := e.svc.UpdatePool(ctx, full); err != nil || !slices.Equal(out.Zones, []string{za.ID}) {
		t.Fatalf("UpdatePool without zones: %+v, %v", out, err)
	}
}

// TestScopedRuleTestUnsharedListUnknown: the rules/test of a zone-scoped
// call evaluates a rule naming a list not shared with the zone as a rule
// naming an unknown list: the same answer for an address in the list and
// one outside it (no membership oracle). Unlimited calls, and lists
// shared with the zone, evaluate normally.
func TestScopedRuleTestUnsharedListUnknown(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	za := e.zone(t, "a.test")
	office := e.list(t, "office", model.ListKindIP, "203.0.113.0/24")
	// An unlimited token's rule: the list is not shared with the zone.
	e.putRules(t, za.ID, policy.PhaseFirewall, fwRule("office", "ip.src in $office", "block"), fwRule("admin", `http.path == "/admin"`, "block"))
	in := RuleTestRequest{URL: "https://www.a.test/", ClientIP: "203.0.113.7"}
	out := RuleTestRequest{URL: "https://www.a.test/", ClientIP: "198.51.100.7"}

	res, err := e.svc.TestRules(ctx, za.ID, in)
	if err != nil || res.FirstTerminating == nil || res.FirstTerminating.RuleID != "office" {
		t.Fatalf("unlimited, address in the list: %+v, %v", res, err)
	}
	phases := func(r RuleTestRequest) string {
		t.Helper()
		res, err := e.svc.TestRules(scoped, za.ID, r)
		if err != nil {
			t.Fatalf("scoped TestRules(%s): %v", r.ClientIP, err)
		}
		b, _ := json.Marshal(struct {
			P any
			F any
		}{res.Phases, res.FirstTerminating})
		return string(b)
	}
	gotIn, gotOut := phases(in), phases(out)
	if gotIn != gotOut {
		t.Fatalf("scoped answers differ by address:\nin:  %s\nout: %s", gotIn, gotOut)
	}
	res, _ = e.svc.TestRules(scoped, za.ID, in)
	if o := outcome(t, res, policy.PhaseFirewall, "office"); o.Result != "unknown" || !strings.Contains(o.Error, "unknown list $office") || res.FirstTerminating != nil {
		t.Fatalf("scoped office rule = %+v, first terminating %+v; want unknown (unknown list)", o, res.FirstTerminating)
	}
	// The zone's other rules still evaluate.
	if res, _ := e.svc.TestRules(scoped, za.ID, RuleTestRequest{URL: "https://www.a.test/admin"}); res.FirstTerminating == nil || res.FirstTerminating.RuleID != "admin" {
		t.Fatalf("scoped, other rule: %+v", res)
	}
	// Shared with the zone: evaluated.
	if _, err := e.svc.SetListSharing(ctx, office.ID, []string{za.ID}, 0); err != nil {
		t.Fatal(err)
	}
	if res, err := e.svc.TestRules(scoped, za.ID, in); err != nil || res.FirstTerminating == nil || res.FirstTerminating.RuleID != "office" {
		t.Fatalf("scoped, shared list: %+v, %v", res, err)
	}
}

// TestScopedRuleWriteKeepsStoredReferences: a zone-scoped write may keep
// (and change around) a phase's rules that reference a list an unlimited
// token put there without sharing it: stored rules are not invalidated.
func TestScopedRuleWriteKeepsStoredReferences(t *testing.T) {
	e := newEnv(t)
	za := e.zone(t, "a.test")
	e.list(t, "office", model.ListKindIP, "203.0.113.0/24")
	e.putRules(t, za.ID, policy.PhaseFirewall, fwRule("office", "ip.src in $office", "block"))
	rules := []model.Rule{fwRule("office", "ip.src in $office", "block"), fwRule("admin", `http.path == "/admin"`, "block")}
	if _, err := e.svc.PutRuleset(scoped, za.ID, policy.PhaseFirewall, rules, 0, false); err != nil {
		t.Fatalf("scoped write keeping an operator's rule: %v", err)
	}
	// Another phase's stored rules do not make the list visible.
	if _, err := e.svc.PutRuleset(scoped, za.ID, policy.PhaseRateLimit, []model.Rule{{ID: "rl", Expression: "ip.src in $office", Action: "log"}}, 0, false); err == nil || !strings.Contains(err.Error(), "unknown list $office") {
		t.Fatalf("scoped write in another phase: %v", err)
	}
}

// TestShareStoredObjectsFromEarlierVersion loads a state file an earlier
// version wrote (testdata/sharing-earlier-version.json: lists and pools
// without zones; zone A's rules reference $office and $agents, zone B's
// $agents and mention "$office" in a string; route of A uses pool web, of
// B web and api). The start shares each list and pool with exactly the
// zones whose stored rules or routes use it, logs one INFO line per
// object, changes no rule or route, and the zone-scoped writes that
// worked before still work. A second start writes nothing.
func TestShareStoredObjectsFromEarlierVersion(t *testing.T) {
	ctx := context.Background()
	src, err := os.ReadFile(filepath.Join("testdata", "sharing-earlier-version.json"))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(path, src, 0o600); err != nil {
		t.Fatal(err)
	}
	if objs := storedJSON(t, path, model.KindList, model.KindPool); strings.Count(objs, "\n") != 5 || strings.Contains(objs, `"zones"`) {
		t.Fatalf("the fixture's lists and pools, want 6 without zones:\n%s", objs)
	}
	const (
		zoneA = "zn_dzovskn2wuhb62zq75xc"
		zoneB = "zn_k3l7coqegd7us6fcfad7"
	)
	open := func(logs *syncBuffer) (*Service, *store.Memory) {
		t.Helper()
		st, err := store.OpenFile(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { st.Close() })
		svc, err := New(Options{Store: st, Hub: configsync.NewHub(configsync.HubOptions{Logger: quietLogger()}), Platform: testPlatform(),
			Logger: slog.New(slog.NewTextHandler(logs, nil))})
		if err != nil {
			t.Fatalf("New over the earlier version's state: %v", err)
		}
		return svc, st
	}
	rulesBefore := storedJSON(t, path, model.KindRuleset, model.KindRoute)

	var logs syncBuffer
	svc, st := open(&logs)
	lists, err := svc.ListLists(ctx)
	if err != nil {
		t.Fatal(err)
	}
	pools, err := svc.ListPools(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{
		"list office": {zoneA}, "list agents": {zoneA, zoneB}, "list unused": {},
		"pool web": {zoneA, zoneB}, "pool api": {zoneB}, "pool spare": {},
	}
	got := map[string][]string{}
	ids := map[string]string{}
	for _, l := range lists {
		got["list "+l.Name], ids["list "+l.Name] = l.Zones, l.ID
	}
	for _, p := range pools {
		got["pool "+p.Name], ids["pool "+p.Name] = p.Zones, p.ID
	}
	for k, w := range want {
		if g, ok := got[k]; !ok || g == nil || !slices.Equal(g, w) {
			t.Errorf("%s shared with %#v, want %v", k, g, w)
		}
	}
	out := logs.String()
	for k := range want {
		kind, name, _ := strings.Cut(k, " ")
		uses := "rules reference"
		if kind == "pool" {
			uses = "routes use"
		}
		line := `level=INFO msg="` + kind + " stored by an earlier version shared with the zones whose " + uses + ` it" component=control ` + kind + "=" + ids[k] + " name=" + name
		if strings.Count(out, line) != 1 {
			t.Errorf("want one line %q in:\n%s", line, out)
		}
	}
	if n := strings.Count(out, "stored by an earlier version"); n != 6 {
		t.Errorf("%d migration lines, want 6:\n%s", n, out)
	}
	if after := storedJSON(t, path, model.KindRuleset, model.KindRoute); after != rulesBefore {
		t.Errorf("stored rules or routes changed:\nbefore %s\nafter  %s", rulesBefore, after)
	}

	// What zone A's editor could write before, it still can.
	if _, err := svc.PutRuleset(scoped, zoneA, policy.PhaseFirewall, []model.Rule{
		fwRule("office", "ip.src in $office", "block"), fwRule("agents", "http.user_agent in $agents", "log"),
	}, 0, true); err != nil {
		t.Errorf("zone A's scoped rule write after the upgrade: %v", err)
	}
	if _, _, err := svc.CreateRoute(scoped, zoneB, &model.Route{Host: "api.b.test", Pools: []string{ids["pool api"], ids["pool web"]}}); err != nil {
		t.Errorf("zone B's scoped route with its pools after the upgrade: %v", err)
	}
	// What it did not use is not shared: B only mentioned "$office".
	if _, err := svc.PutRuleset(scoped, zoneB, policy.PhaseFirewall, []model.Rule{fwRule("o", "ip.src in $office", "block")}, 0, true); err == nil {
		t.Error("zone B may reference $office, which its rules only mention in a string")
	}
	rev := st.Rev()
	st.Close()

	// A second start: nothing to share, nothing written or logged.
	var again syncBuffer
	_, st2 := open(&again)
	if st2.Rev() != rev || strings.Contains(again.String(), "earlier version") {
		t.Errorf("second start: rev %d (was %d), logs:\n%s", st2.Rev(), rev, again.String())
	}
}

// storedJSON returns the documents of kinds in the state file at path.
func storedJSON(t *testing.T, path string, kinds ...string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var sf struct {
		Docs []struct {
			Kind string          `json:"kind"`
			ID   string          `json:"id"`
			Data json.RawMessage `json:"data"`
		} `json:"docs"`
	}
	if err := json.Unmarshal(b, &sf); err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, d := range sf.Docs {
		if slices.Contains(kinds, d.Kind) {
			out = append(out, d.Kind+"/"+d.ID+"="+string(d.Data))
		}
	}
	return strings.Join(out, "\n")
}

// TestScopedRuleWriteStoredOnlyListKeptRulesOnly: an operator's rule names
// a list not shared with the zone. A zone-scoped write may keep that rule
// unchanged (same ID and expression; enabled or not, moved, with rules
// changed around it), but a rule the write adds or changes naming the list
// fails exactly as a rule naming a list that does not exist: same error
// text and fields, alone or with other errors. So the operator's rule does
// not open the list to new rules (a membership oracle through live
// traffic), and an editor's rule cannot pin it.
func TestScopedRuleWriteStoredOnlyListKeptRulesOnly(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	za := e.zone(t, "a.test")
	partners := e.list(t, "partners", model.ListKindString, "secret-partner-co")
	op := fwRule("op", `http.host in $partners`, "log")
	e.putRules(t, za.ID, policy.PhaseFirewall, op)

	// write runs a zone-scoped dry run of rules and returns its error
	// text, with the missing list's name ($partnerz, the same length)
	// written as $partners.
	write := func(rules ...model.Rule) string {
		t.Helper()
		_, err := e.svc.PutRuleset(scoped, za.ID, policy.PhaseFirewall, rules, 0, true)
		return strings.ReplaceAll(errText(err), "$partnerz", "$partners")
	}
	probe := func(list string) model.Rule {
		return fwRule("probe", `http.request.headers["x-q"] in $`+list, "block")
	}
	changedOp := func(list string) model.Rule { return fwRule("op", `http.request.headers["x-q"] in $`+list, "log") }
	copyOp := func(list string) model.Rule { return fwRule("op2", `http.host in $`+list, "log") }
	badAction := fwRule("bad", `http.path == "/x"`, "explode")
	for _, tc := range []struct {
		name              string
		unshared, missing []model.Rule
	}{
		{"new rule beside the kept one", []model.Rule{op, probe("partners")}, []model.Rule{op, probe("partnerz")}},
		{"new rule instead of it", []model.Rule{probe("partners")}, []model.Rule{probe("partnerz")}},
		{"its expression changed", []model.Rule{changedOp("partners")}, []model.Rule{changedOp("partnerz")}},
		{"its expression under another ID", []model.Rule{op, copyOp("partners")}, []model.Rule{op, copyOp("partnerz")}},
		{"with another error", []model.Rule{badAction, probe("partners"), op}, []model.Rule{badAction, probe("partnerz"), op}},
	} {
		got, want := write(tc.unshared...), write(tc.missing...)
		if got == "" || got != want || !strings.Contains(got, "unknown list $partners") {
			t.Errorf("%s:\nunshared list: %q\nmissing list:  %q\nwant the same validation error", tc.name, got, want)
		}
		if slices.Contains(tc.unshared, op) && strings.Contains(got, "rule op:") {
			t.Errorf("%s: the kept rule is reported: %q", tc.name, got)
		}
	}
	if got := write(op, probe("partners")); !strings.HasPrefix(got, "validation failed: rules[1].expression: rule probe: unknown list $partners (line 1, column ") {
		t.Errorf("new rule beside the kept one: %q", got)
	}

	// The kept rule: unchanged, disabled, moved, other rules around it.
	off := false
	disabled := op
	disabled.Enabled = &off
	for _, rules := range [][]model.Rule{
		{op},
		{disabled},
		{fwRule("admin", `http.path == "/admin"`, "block"), op},
	} {
		if got := write(rules...); got != "" {
			t.Errorf("keeping the operator's rule (%v): %s", rules, got)
		}
	}
	// Refused writes pin nothing: once the operator removes its rule, the
	// list can be deleted. An unlimited call is not limited.
	if _, err := e.svc.PutRuleset(scoped, za.ID, policy.PhaseFirewall, []model.Rule{probe("partners")}, 0, false); err == nil {
		t.Fatal("a zone-scoped write added a rule on the unshared list")
	}
	if _, err := e.svc.PutRuleset(ctx, za.ID, policy.PhaseFirewall, []model.Rule{op, probe("partners")}, 0, true); err != nil {
		t.Fatalf("unlimited write: %v", err)
	}
	e.putRules(t, za.ID, policy.PhaseFirewall, fwRule("admin", `http.path == "/admin"`, "block"))
	if _, err := e.svc.DeleteList(ctx, partners.ID, 0); err != nil {
		t.Fatalf("deleting the list once the operator's rule is gone: %v", err)
	}
}

// scanCountingStore counts the List calls of its transactions by kind.
type scanCountingStore struct {
	store.Store
	mu    sync.Mutex
	scans map[string]int
}

func (c *scanCountingStore) View(ctx context.Context, fn func(store.Tx) error) error {
	return c.Store.View(ctx, func(tx store.Tx) error { return fn(scanCountingTx{tx, c}) })
}

func (c *scanCountingStore) Update(ctx context.Context, fn func(store.Tx) error) (model.Rev, error) {
	return c.Store.Update(ctx, func(tx store.Tx) error { return fn(scanCountingTx{tx, c}) })
}

type scanCountingTx struct {
	store.Tx
	c *scanCountingStore
}

func (t scanCountingTx) List(kind, scope string) ([]store.Doc, error) {
	t.c.mu.Lock()
	t.c.scans[kind]++
	t.c.mu.Unlock()
	return t.Tx.List(kind, scope)
}

// earlierVersionStore returns a store as an earlier version left it: n
// lists l<i> and n pools p<i> without zones; 40 zones z<k>, each with a
// firewall rule naming $l<k%n>, a rule mentioning "$l<k%n>" in a string
// and a route using p<k%n>. Zone z0 also has a rule that does not compile
// (it names a missing list) and contains "$l1"; a ruleset and a route of a
// zone that no longer exists use l0 and p0.
func earlierVersionStore(t *testing.T, n int) *store.Memory {
	t.Helper()
	st := store.NewMemory()
	t.Cleanup(func() { st.Close() })
	_, err := st.Update(context.Background(), func(tx store.Tx) error {
		for i := range n {
			if err := store.Create(tx, model.KindList, &model.List{Meta: model.Meta{ID: fmt.Sprintf("ls_l%03d", i)}, Name: fmt.Sprintf("l%d", i), Kind: model.ListKindIP, Items: []string{"192.0.2.1"}}); err != nil {
				return err
			}
			if err := store.Create(tx, model.KindPool, &model.Pool{Meta: model.Meta{ID: fmt.Sprintf("pl_p%03d", i)}, Name: fmt.Sprintf("p%d", i), Origins: []model.Origin{{Name: "o", Address: "192.0.2.80"}}}); err != nil {
				return err
			}
		}
		zone := func(k int, id string, exists bool) error {
			if exists {
				z := &model.Zone{Meta: model.Meta{ID: id}, Name: fmt.Sprintf("z%d.test", k), Settings: model.DefaultZoneSettings()}
				if err := store.Create(tx, model.KindZone, z); err != nil {
					return err
				}
			}
			rules := []model.Rule{
				fwRule("named", fmt.Sprintf("ip.src in $l%d", k%n), "block"),
				fwRule("mentioned", fmt.Sprintf(`http.path == "/$l%d"`, (k+1)%n), "block"),
			}
			if k == 0 {
				rules = append(rules, fwRule("broken", "ip.src in $ghost or ip.src in $l1", "block"))
			}
			rs := &model.Ruleset{Meta: model.Meta{ID: "rs_" + id}, ZoneID: id, Phase: policy.PhaseFirewall, Rules: rules}
			rs.Normalize()
			if err := store.Create(tx, model.KindRuleset, rs); err != nil {
				return err
			}
			return store.Create(tx, model.KindRoute, &model.Route{Meta: model.Meta{ID: "rt_" + id}, ZoneID: id, Host: fmt.Sprintf("www.z%d.test", k), Pools: []string{fmt.Sprintf("pl_p%03d", k%n)}})
		}
		for k := range 40 {
			if err := zone(k, fmt.Sprintf("zn_z%03d", k), true); err != nil {
				return err
			}
		}
		return zone(0, "zn_gone", false)
	})
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// TestShareStoredObjectsReadsRulesetsAndRoutesOnce: the start migration
// reads the rulesets and the routes once, whatever the number of lists and
// pools to share (it runs in one store transaction before anything is
// served), and shares each object with the zones the per-object rule
// (listUses, the routes using a pool, existing zones only) names.
func TestShareStoredObjectsReadsRulesetsAndRoutesOnce(t *testing.T) {
	ctx := context.Background()
	scans := map[int]map[string]int{}
	for _, n := range []int{3, 30} {
		st := earlierVersionStore(t, n)
		want := map[string][]string{}
		if err := st.View(ctx, func(tx store.Tx) error {
			for i := range n {
				zones, err := legacyListZones(tx, fmt.Sprintf("l%d", i))
				if err != nil {
					return err
				}
				want[fmt.Sprintf("ls_l%03d", i)] = zones
				routes, err := poolRoutes(tx, fmt.Sprintf("pl_p%03d", i))
				if err != nil {
					return err
				}
				if want[fmt.Sprintf("pl_p%03d", i)], err = existingZones(tx, routeZones(routes)); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(want["ls_l001"], "zn_z000") || slices.Contains(want["ls_l000"], "zn_gone") || len(want["ls_l002"]) == 0 {
			t.Fatalf("n=%d: the fixture does not exercise the use rules: %v", n, want)
		}
		cs := &scanCountingStore{Store: st, scans: map[string]int{}}
		svc, err := New(Options{Store: cs, Hub: configsync.NewHub(configsync.HubOptions{Logger: quietLogger()}), Platform: testPlatform(), Logger: quietLogger()})
		if err != nil {
			t.Fatal(err)
		}
		scans[n] = maps.Clone(cs.scans)
		lists, err := svc.ListLists(ctx)
		if err != nil {
			t.Fatal(err)
		}
		pools, err := svc.ListPools(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range lists {
			if !slices.Equal(l.Zones, want[l.ID]) || l.Zones == nil {
				t.Errorf("n=%d: list %s shared with %#v, want %v", n, l.Name, l.Zones, want[l.ID])
			}
		}
		for _, p := range pools {
			if !slices.Equal(p.Zones, want[p.ID]) || p.Zones == nil {
				t.Errorf("n=%d: pool %s shared with %#v, want %v", n, p.Name, p.Zones, want[p.ID])
			}
		}
	}
	for _, kind := range []string{model.KindRuleset, model.KindRoute} {
		if few, many := scans[3][kind], scans[30][kind]; few != many || many > 1 {
			t.Errorf("the start reads every %s %d times for 3 lists and pools, %d times for 30; want once", kind, few, many)
		}
	}
}

// TestShareErrorsNameTheSentElement: a sharing validation error names the
// element as the request sent it ("zones[i]" with i its index in the
// request), although zones are sorted and de-duplicated before they are
// checked: for SetListSharing, SetPoolSharing and the zones of list and
// pool creates and updates.
func TestShareErrorsNameTheSentElement(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	a := e.zone(t, "a.test").ID
	const nosuch = "zn_00000000000000000000" // sorts before every zone ID
	office := e.list(t, "office", model.ListKindIP, "203.0.113.0/24")
	web := e.pool(t, "web", "192.0.2.80")
	origins := []model.Origin{{Name: "o1", Address: "192.0.2.80"}}
	fields := func(err error) string {
		t.Helper()
		var ve *model.ValidationError
		if !errors.As(err, &ve) {
			t.Fatalf("err = %v, want a validation error", err)
		}
		var out []string
		for _, fe := range ve.Errors {
			out = append(out, fe.Field+": "+fe.Message)
		}
		return strings.Join(out, "; ")
	}
	for _, tc := range []struct {
		name, want string
		run        func() error
	}{
		{"SetListSharing, unknown zone", `zones[1]: unknown zone "` + nosuch + `"`, func() error {
			_, err := e.svc.SetListSharing(ctx, office.ID, []string{a, nosuch}, 0)
			return err
		}},
		{"SetListSharing, * with a zone", `zones[1]: "*" shares with every zone`, func() error {
			_, err := e.svc.SetListSharing(ctx, office.ID, []string{a, "*"}, 0)
			return err
		}},
		{"SetListSharing, not a zone ID", `zones[1]: "BAD" is not a zone ID`, func() error {
			_, err := e.svc.SetListSharing(ctx, office.ID, []string{nosuch, "BAD"}, 0)
			return err
		}},
		{"SetPoolSharing, duplicates", `zones[2]: unknown zone "` + nosuch + `"`, func() error {
			_, _, err := e.svc.SetPoolSharing(ctx, web.ID, []string{" " + a, a, nosuch}, 0)
			return err
		}},
		{"CreateList", `zones[1]: unknown zone "` + nosuch + `"`, func() error {
			_, err := e.svc.CreateList(ctx, &model.List{Name: "other", Kind: model.ListKindIP, Zones: []string{a, nosuch}}, false)
			return err
		}},
		{"UpdateList", `zones[1]: "*" shares with every zone`, func() error {
			_, err := e.svc.UpdateList(ctx, &model.List{Meta: model.Meta{ID: office.ID}, Name: "office", Kind: model.ListKindIP, Zones: []string{a, "*"}}, false)
			return err
		}},
		{"CreatePool", `zones[1]: unknown zone "` + nosuch + `"`, func() error {
			_, _, err := e.svc.CreatePool(ctx, &model.Pool{Name: "other", Origins: origins, Zones: []string{a, nosuch}})
			return err
		}},
		{"UpdatePool", `zones[1]: unknown zone "` + nosuch + `"`, func() error {
			_, _, err := e.svc.UpdatePool(ctx, &model.Pool{Meta: model.Meta{ID: web.ID}, Name: "web", Origins: origins, Zones: []string{a, nosuch}})
			return err
		}},
	} {
		if got := fields(tc.run()); !strings.HasPrefix(got, tc.want) {
			t.Errorf("%s: %q, want it to start with %q", tc.name, got, tc.want)
		}
	}
}
