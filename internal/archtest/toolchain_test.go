package archtest

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// runMake runs a Makefile target of the module with GO set to a stub
// script (body), GOTOOLCHAIN unset in the environment and a go env file
// that sets GOTOOLCHAIN=local, as `go env -w GOTOOLCHAIN=local` does. It
// returns the output and whether make succeeded.
func runMake(t *testing.T, target, body string) (string, bool) {
	t.Helper()
	mk, err := exec.LookPath("make")
	if err != nil {
		t.Skip("make not installed")
	}
	dir := t.TempDir()
	stub := filepath.Join(dir, "go")
	if err := os.WriteFile(stub, []byte("#!/bin/sh\n"+body), 0o755); err != nil {
		t.Fatal(err)
	}
	goenv := filepath.Join(dir, "goenv")
	if err := os.WriteFile(goenv, []byte("GOTOOLCHAIN=local\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(mk, "-s", "-C", moduleRoot(t), target, "GO="+stub, "VERSION=test", "COMMIT=test")
	cmd.Env = slices.DeleteFunc(os.Environ(), func(kv string) bool {
		return strings.HasPrefix(kv, "GOTOOLCHAIN=") || strings.HasPrefix(kv, "GOENV=") ||
			strings.HasPrefix(kv, "MAKEFLAGS=") || strings.HasPrefix(kv, "MFLAGS=")
	})
	cmd.Env = append(cmd.Env, "GOENV="+goenv)
	out, err := cmd.CombinedOutput()
	return string(out), err == nil
}

// TestMakefileLeavesTheToolchainToTheUser is the regression test of review
// finding tc-completeness-2: the Makefile exported GOTOOLCHAIN=auto, which
// overrode a `go env -w GOTOOLCHAIN=local` (the go command reads its env
// file only when the variable is not in the environment), and `make vuln`
// forced go$(go line)+auto, so a newer local go built govulncheck with
// the older go.mod minimum.
func TestMakefileLeavesTheToolchainToTheUser(t *testing.T) {
	out, ok := runMake(t, "vet", `echo "GOTOOLCHAIN=${GOTOOLCHAIN-unset}"`+"\n")
	if !ok || strings.TrimSpace(out) != "GOTOOLCHAIN=unset" {
		t.Errorf("make vet: %q (ok %v), want GOTOOLCHAIN=unset: the user's go env setting must decide", out, ok)
	}

	// vuln builds govulncheck with the toolchain the module's go commands
	// use (go env GOVERSION), here a local go newer than the go line.
	vuln := `case "$1" in
list) exit 0 ;;
env) echo go1.99.1 ;;
run) echo "run GOTOOLCHAIN=${GOTOOLCHAIN-unset}" ;;
esac
`
	out, ok = runMake(t, "vuln", vuln)
	if !ok || !strings.Contains(out, "run GOTOOLCHAIN=go1.99.1\n") {
		t.Errorf("make vuln: %q (ok %v), want govulncheck run with GOTOOLCHAIN=go1.99.1", out, ok)
	}

	// A toolchain that cannot build the module (go list -m fails, as
	// under GOTOOLCHAIN=local with an older go) stops vuln before
	// govulncheck runs.
	out, ok = runMake(t, "vuln", "case \"$1\" in list) echo 'go: go.mod requires go >= 1.27.5' >&2; exit 1 ;; *) echo \"ran $1\" ;; esac\n")
	if ok || strings.Contains(out, "ran ") || !strings.Contains(out, "go.mod requires go") {
		t.Errorf("make vuln with a toolchain that cannot build the module: %q (ok %v), want the go command's error and no run", out, ok)
	}
}
