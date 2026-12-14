package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/Praximations/cloudflare/internal/api"
)

// auditVerifyFlags are the flags of `platform audit verify`.
type auditVerifyFlags struct {
	file, prev string
}

func setupAuditVerify(fs *flag.FlagSet, e *env) func(context.Context) int {
	f := &auditVerifyFlags{}
	fs.StringVar(&f.file, "file", api.AuditFileName, "audit log `file` to verify")
	fs.StringVar(&f.prev, "prev", "", "`hash` (64 hex digits) the file's first entry must follow: the last hash of the file it continues, its .1 (default: the start of a chain)")
	return func(context.Context) int { return runAuditVerify(e, f) }
}

// runAuditVerify recomputes the hash chain of an audit log. Exit 0 with the
// number of entries and the last hash; 1 with the line and the reason of
// the first break (or when the file cannot be read); 2 for bad flags.
func runAuditVerify(e *env, f *auditVerifyFlags) int {
	const cmd = "audit verify"
	var prev [sha256.Size]byte
	if f.prev != "" {
		b, err := hex.DecodeString(f.prev)
		if err != nil || len(b) != sha256.Size {
			return e.usageErr(cmd, "-prev %q: want %d hex digits (a hash printed by platform audit verify)", f.prev, 2*sha256.Size)
		}
		copy(prev[:], b)
	}
	file, err := os.Open(f.file)
	if err != nil {
		return e.fail(fmt.Errorf("audit verify: %w", err))
	}
	defer file.Close()
	res, err := api.VerifyAuditLog(file, prev)
	var ce *api.AuditChainError
	switch {
	case errors.As(err, &ce):
		fmt.Fprintf(e.stderr, "platform audit verify: %s: chain broken at line %d: %s\n", f.file, ce.Line, ce.Reason)
		return exitFail
	case err != nil:
		return e.fail(fmt.Errorf("audit verify: %s: %w", f.file, err))
	}
	fmt.Fprintf(e.stdout, "ok entries=%d first_seq=%d last_seq=%d last_hash=%s\n", res.Entries, res.FirstSeq, res.LastSeq, res.LastHash)
	return exitOK
}
