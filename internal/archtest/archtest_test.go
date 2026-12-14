// Package archtest enforces the dependency rules from docs/ARCHITECTURE.md §3
// and the dependency tiers from docs/DECISIONS.md D6:
//
//   - T0 (edge data plane) never imports the control plane, the store, the
//     compiler or the API, so the request path cannot call them.
//   - Contract packages (edgeconfig, policy) stay leaves.
//   - Every internal package must have a declared rule. Adding a package
//     means deciding where it sits.
//   - Third-party modules are limited to an explicit allow-list (D1).
//   - Data-plane and policy code does not call panic(); failures are values,
//     and stage boundaries recover only as a last resort (D6).
package archtest

import (
	"bytes"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

const module = "github.com/Praximations/cloudflare/"

// rule lists the internal packages (by prefix, relative to the module) a
// package may import. any=true marks composition roots.
type rule struct {
	pkg   string
	allow []string
	any   bool
}

// Longest matching pkg prefix wins.
var rules = []rule{
	// Leaves and contracts.
	{pkg: "internal/edgeconfig"},
	// The origin address classes the edge's dial policy enforces and the
	// control plane checks pools against at save time: a leaf both sides
	// import (through their internal/edgeconfig allowance).
	{pkg: "internal/edgeconfig/originaddr"},
	{pkg: "internal/policy"},
	{pkg: "internal/model"},
	{pkg: "internal/certs"},
	{pkg: "internal/connector"}, // ships to customer hosts: no platform internals
	{pkg: "internal/tlskex"},    // key-exchange measurement and enforcement (standard library only)

	// Control-plane side (T2).
	{pkg: "internal/store", allow: []string{"internal/model"}},
	{pkg: "internal/configsync", allow: []string{"internal/edgeconfig"}},
	{pkg: "internal/compile", allow: []string{"internal/model", "internal/edgeconfig", "internal/policy"}},
	{pkg: "internal/rollout", allow: []string{"internal/edgeconfig", "internal/configsync"}},
	{pkg: "internal/fleet", allow: []string{"internal/model", "internal/edgeconfig", "internal/configsync"}},
	{pkg: "internal/control", allow: []string{
		"internal/model", "internal/store", "internal/compile", "internal/configsync",
		"internal/certs", "internal/edgeconfig", "internal/policy", "internal/rollout", "internal/fleet",
	}},
	{pkg: "internal/api", allow: []string{
		"internal/control", "internal/model", "internal/store", "internal/configsync",
		"internal/edgeconfig", "internal/policy", "internal/rollout", "internal/fleet",
		"internal/tlskex",
	}},

	// Data plane (T0): only the contracts and its own sub-packages.
	{pkg: "internal/edge", allow: []string{"internal/edge", "internal/edgeconfig", "internal/configsync", "internal/policy", "internal/tlskex"}},

	// Composition roots.
	{pkg: "internal/assemble", any: true}, // shared wiring of cmd/platform and testenv
	{pkg: "internal/testenv", any: true},
	{pkg: "internal/archtest", any: true},
	{pkg: "internal/conformance", any: true}, // cross-component tests (test-only)
	{pkg: "internal/e2e", any: true},         // end-to-end tests (test-only)
	{pkg: "internal/replay", any: true},      // incident-replay harness (O0; test harness)
	{pkg: "cmd", any: true},
}

// Third-party modules allowed anywhere (D1). Anything else needs a decision.
var thirdParty = []string{
	"github.com/miekg/dns",
	"golang.org/x/crypto/",
	"golang.org/x/net/",
}

// Packages where calling panic() is forbidden outside tests.
var noPanic = []string{"internal/edge", "internal/policy", "internal/edgeconfig", "internal/configsync"}

type pkgInfo struct {
	ImportPath string
	Dir        string
	GoFiles    []string
	Imports    []string
	Standard   bool
	Error      *struct{ Err string }
}

func listPackages(t *testing.T) []pkgInfo {
	t.Helper()
	cmd := exec.Command("go", "list", "-e", "-json", "./...")
	cmd.Dir = moduleRoot(t)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, stderr.String())
	}
	var pkgs []pkgInfo
	dec := json.NewDecoder(bytes.NewReader(out))
	for {
		var p pkgInfo
		if err := dec.Decode(&p); err == io.EOF {
			break
		} else if err != nil {
			t.Fatalf("decode go list output: %v", err)
		}
		pkgs = append(pkgs, p)
	}
	if len(pkgs) == 0 {
		t.Fatal("go list returned no packages")
	}
	return pkgs
}

func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found")
		}
		dir = parent
	}
}

func hasPrefixPath(p, prefix string) bool {
	return p == prefix || strings.HasPrefix(p, prefix+"/")
}

func ruleFor(rel string) (rule, bool) {
	best, found := rule{}, false
	for _, r := range rules {
		if hasPrefixPath(rel, r.pkg) && (!found || len(r.pkg) > len(best.pkg)) {
			best, found = r, true
		}
	}
	return best, found
}

func TestImportRules(t *testing.T) {
	var violations []string
	for _, p := range listPackages(t) {
		if p.Error != nil {
			violations = append(violations, p.ImportPath+": "+p.Error.Err)
			continue
		}
		rel := strings.TrimPrefix(p.ImportPath, module)
		r, ok := ruleFor(rel)
		if !ok {
			violations = append(violations, rel+": no dependency rule; add one to internal/archtest")
			continue
		}
		for _, imp := range p.Imports {
			if !strings.HasPrefix(imp, module) {
				if isStdlib(imp) || allowedThirdParty(imp) {
					continue
				}
				violations = append(violations, rel+" imports third-party "+imp+" (not on the D1 allow-list)")
				continue
			}
			target := strings.TrimPrefix(imp, module)
			if r.any || hasPrefixPath(target, rel) {
				continue
			}
			ok := false
			for _, a := range r.allow {
				if hasPrefixPath(target, a) {
					ok = true
					break
				}
			}
			if !ok {
				violations = append(violations, rel+" must not import "+target)
			}
		}
	}
	report(t, violations)
}

func isStdlib(imp string) bool {
	first, _, _ := strings.Cut(imp, "/")
	return !strings.Contains(first, ".")
}

func allowedThirdParty(imp string) bool {
	for _, a := range thirdParty {
		if imp == strings.TrimSuffix(a, "/") || strings.HasPrefix(imp, a) || strings.HasPrefix(imp, a+"/") {
			return true
		}
	}
	return false
}

// TestNoPanicInDataPlane forbids panic() calls in non-test files of
// data-plane and contract packages. A justified exception carries the
// comment "archtest:allow-panic" on the same line or the line above.
func TestNoPanicInDataPlane(t *testing.T) {
	var violations []string
	fset := token.NewFileSet()
	for _, p := range listPackages(t) {
		rel := strings.TrimPrefix(p.ImportPath, module)
		guarded := false
		for _, g := range noPanic {
			if hasPrefixPath(rel, g) {
				guarded = true
			}
		}
		if !guarded {
			continue
		}
		for _, f := range p.GoFiles {
			path := filepath.Join(p.Dir, f)
			src, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			file, err := parser.ParseFile(fset, path, src, parser.ParseComments)
			if err != nil {
				t.Fatal(err)
			}
			lines := strings.Split(string(src), "\n")
			ast.Inspect(file, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				id, ok := call.Fun.(*ast.Ident)
				if !ok || id.Name != "panic" || id.Obj != nil { // id.Obj != nil: a local shadowing func
					return true
				}
				line := fset.Position(call.Pos()).Line
				if allowed(lines, line) {
					return true
				}
				violations = append(violations, rel+"/"+f+":"+strconv.Itoa(line)+": panic() in data-plane code")
				return true
			})
		}
	}
	report(t, violations)
}

func allowed(lines []string, line int) bool {
	for _, l := range []int{line - 1, line - 2} { // 1-based line -> index line-1; also the line above
		if l >= 0 && l < len(lines) && strings.Contains(lines[l], "archtest:allow-panic") {
			return true
		}
	}
	return false
}

func report(t *testing.T, v []string) {
	t.Helper()
	sort.Strings(v)
	for _, s := range v {
		t.Error(s)
	}
}
