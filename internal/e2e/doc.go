// Package e2e holds the platform's end-to-end tests (test files only; run
// them with `make e2e` or `go test -race ./internal/e2e/...`). Each test
// starts a complete platform in process with internal/testenv (control
// plane, API on 127.0.0.1:0, edges with real listeners) and checks what a
// visitor or an operator sees: DNS answers, HTTP and HTTPS through the
// edges, load balancing and failover, caching, config propagation, fail
// static and last-known-good restarts, enrollment over HTTP and config
// signatures.
package e2e
