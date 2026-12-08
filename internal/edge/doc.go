// Package edge is the data-plane composition root: it turns the edge
// modules (proxy, security, cache, dnsserver, health, tunnel, telemetry)
// into one edge process that serves from immutable config generations,
// fails static, supervises itself and reports its state (contracts C1, C2,
// C4, C5; decisions D3, D6).
//
// It wires, supervises and reports; it holds no business logic that
// belongs in a module.
//
// # Generations
//
// A generation is one loaded config with every module view built from it
// (proxy, security, cache, dns) and the HTTP handler composed once:
//
//	proxy.Ingress -> [Options.Chaos] -> security.Security -> proxy.Router
//	    -> security.CachePhase -> cache.Stage -> proxy.Forwarder
//
// security.Security serves the challenge verification endpoint
// (POST /.well-known/edge-challenge/verify) itself before any phase and
// before Router, so it needs no route; the chain therefore does not add a
// separate security.HandleChallenge intercept. Tunnel origins are reached by
// the proxy through tunnel.Registry.RoundTripper.
//
// The live generation sits in an atomic.Pointer. Each request, TLS handshake
// and DNS query loads it once, so in-flight requests finish on the
// generation they started with. Before the first generation, HTTP answers
// 503, DNS answers REFUSED and /readyz reports not ready.
//
// # Loading
//
// Load verifies the config (schema, then signatures with
// Options.TrustedKeys), builds every view and swaps atomically; if any
// module rejects the config, the edge keeps serving the current generation
// and reports the rejection (Status.Rejected, Status.Error). Per-module
// degradations (Warnings) do not reject: they raise the "load_warnings"
// alarm. After a swap the health checker and the tunnel registry are
// reconciled with the new config. A config with the live (Epoch, Rev) is a
// no-op; an older revision of the same epoch (an aborted rollout) is
// applied: that is the fast global revert path (D3).
//
// # Watchdog and last-known-good
//
// After a swap the Watchdog watches the new generation's own counters for
// WatchdogOptions.Window. Recovered panics, or an edge-error ratio above the
// limit, revert the edge (a pointer swap: views are immutable) to the last
// good generation or, when no generation has proven good yet, to the
// generation that was live before (which then gets a window of its own).
// The reverted revision is never re-applied automatically; with nothing to
// revert to the edge keeps the faulty generation and raises
// "watchdog_no_fallback". A clean window marks the generation good; only
// then is it written to StateDir as last-known-good (LKG). On start the LKG
// is loaded before the first poll, so the edge serves even when the control
// plane is down (fail static).
//
// The counters (Status.Gate) are taken since the generation was installed:
// requests and 5xx from the generation's own proxy view; edge errors are its
// requests answered internal_error or policy_unavailable, plus security
// phase failures that did not fail closed (fail open, cache bypass) and
// cache internal errors; panics are those recovered by the proxy, by the
// security phases and while answering DNS. Every counter is the
// generation's own (its proxy, security, cache and DNS views count what
// they served), so a request or query still in flight on the previous
// generation is never charged to the new one. Requests refused by the
// origin dial policy (origin_forbidden) are not edge errors.
//
// # Origin dial policy
//
// Tenants choose origin addresses, so the edge must not connect wherever
// they point it (server-side request forgery). Options.Origins (package
// egress) is enforced at connect time, after DNS resolution, by the
// proxy's origin transport and by the active health checks (HTTP, HTTPS
// and TCP; health checks do not follow redirects). Its zero value is the
// production default: loopback, link-local (169.254.169.254, the metadata
// service of most clouds), the cloud metadata and host-agent addresses
// outside link-local ranges (Azure's 168.63.129.16, Alibaba's
// 100.100.100.200, AWS's fd00:ec2::254 and the others egress lists; never
// opened by AllowPrivate), unspecified, multicast and broadcast addresses,
// private and other non-global ranges, and the addresses of the edge
// itself are refused: those of its listeners, and for a wildcard bind
// every host address and every address of a prefix assigned to a loopback
// interface (anycast, AnyIP; local routes that are not interface
// addresses must be listed in Origins.DenyCIDRs). A refused request is
// answered 502 with X-Edge-Error origin_forbidden, also when another
// address of the origin's name failed first for another reason, and
// counted (proxy statistics, telemetry, edge_proxy_origin_forbidden_total);
// a refused health probe marks the origin unhealthy and is logged once per
// origin. Private origins are reached through tunnels, which the policy
// does not affect.
//
// # Fault injection
//
// Options.Chaos is the fault-injection hook of the incident-replay harness
// (O0): it wraps each generation's handler just inside proxy.Ingress, so the
// faults it injects (panics, edge errors, latency) are recovered, counted
// and acted on exactly like real faults. It is nil in production.
//
// # Admin
//
// AdminHandler serves /livez, /readyz, /metrics (Prometheus text), /status
// and /debug/config (a redacted summary that never contains private keys,
// secrets, secret hashes, tokens, challenge keys or record data). With
// Options.AdminToken, /status and /debug/* require it as a bearer token.
package edge
