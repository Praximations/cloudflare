package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"flag"
	"fmt"
	"strings"
	"time"

	"github.com/Praximations/cloudflare/internal/api"
)

// tokenPrefix starts every admin token `platform token new` makes, so that
// secret scanners can recognise one in a log or a repository.
const tokenPrefix = "plt_"

// tokenNewFlags are the flags of `platform token new`.
type tokenNewFlags struct {
	name, role, zones string
	expires           time.Duration
}

func setupTokenNew(fs *flag.FlagSet, e *env) func(context.Context) int {
	f := &tokenNewFlags{}
	fs.StringVar(&f.name, "name", "", "token `name`, 1-64 characters of a-z, 0-9, '.', '_' and '-', unique across the token files (required)")
	fs.StringVar(&f.role, "role", "", "`role`: viewer, editor, operator, approver or admin (required)")
	fs.StringVar(&f.zones, "zones", "", "comma-separated zone `IDs` the token is limited to (viewer and editor only; required for editor)")
	fs.DurationVar(&f.expires, "expires", 0, "lifetime of the token, e.g. 720h (default: it never expires)")
	return func(context.Context) int { return runTokenNew(e, f, time.Now()) }
}

// runTokenNew prints a new random token on the first line of stdout and
// its v2 token file line on the second. The token is written nowhere else.
func runTokenNew(e *env, f *tokenNewFlags, now time.Time) int {
	const cmd = "token new"
	switch {
	case f.name == "":
		return e.usageErr(cmd, "-name is required")
	case f.role == "":
		return e.usageErr(cmd, "-role is required")
	case f.expires < 0:
		return e.usageErr(cmd, "-expires %s: must not be negative", f.expires)
	}
	var zones []string
	if f.zones != "" {
		for _, z := range strings.Split(f.zones, ",") {
			zones = append(zones, strings.TrimSpace(z))
		}
	}
	var expires time.Time
	if f.expires > 0 {
		expires = now.Add(f.expires).UTC().Truncate(time.Second)
	}
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return e.fail(fmt.Errorf("token new: %w", err))
	}
	token := tokenPrefix + base64.RawURLEncoding.EncodeToString(b[:])
	// The line is checked as the token file parser checks it.
	line, err := api.TokenLine(f.name, token, api.Role(f.role), zones, expires)
	if err != nil {
		return e.usageErr(cmd, "%v", err)
	}
	fmt.Fprintf(e.stdout, "%s\n%s\n", token, line)
	fmt.Fprintf(e.stderr, "platform token new: line 1 is the token (shown once: give it to its user); add line 2 to an -admin-token-file of platform control\n")
	return exitOK
}
