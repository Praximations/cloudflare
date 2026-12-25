# The platform

The platform is a networking and internet-infrastructure platform written
in Go. It hosts domains on authoritative DNS and puts a reverse proxy in
front of their web servers: requests for a proxied name reach an edge,
which terminates TLS with a managed certificate, applies the zone's
security and cache rules, and forwards to a healthy origin chosen by
route, pool and load-balancing strategy, failing over when origins go
down. A control plane owns the desired state behind a REST API and
compiles it into immutable, versioned (optionally signed) configurations
that edges pull, roll out in stages and keep serving from disk when the
control plane is unreachable. One binary, `platform`, runs the control
plane, the edges, tunnel connectors and the operator tools.

## Status

Early and in active development: not production-ready. What exists and is
tested:

- zones with delegation checks, authoritative DNS (UDP and TCP; A, AAAA,
  CNAME, TXT, MX, NS, SRV, CAA; proxied names answer with edge addresses,
  steered away from edges that stop reporting, within answer-set floors);
- an HTTP and HTTPS reverse proxy with SNI certificate selection, routes by
  host and path, pools with four load-balancing strategies, active health
  checks, passive outlier ejection and pool failover, and an origin dial
  policy that refuses loopback, private and cloud metadata addresses unless
  allowed;
- certificates from a built-in dev CA or from an ACME CA (dns-01 from the
  platform's own DNS, http-01 from the edges), whose account key can be
  replaced without a restart. The ACME path is tested end to end against
  Pebble, a test CA, not yet against Let's Encrypt itself;
- an edge HTTP cache, security rule phases (a managed WAF, rate limiting,
  bot signals, access control) whose cost is bounded when rules are
  written and again at the edge, with a CPU share per zone;
- secure tunnels with an outbound-only connector, which authenticates with
  the tunnel's secret or, without sending anything reusable, with a key
  pair; secrets rotate with a grace period (see
  [Tunnels and connector keys](#tunnels-and-connector-keys));
- config distribution by HTTP long-poll, node enrollment with join tokens
  and per-node tokens that rotate safely, staged rollouts with health
  gates, change-size guards and a change budget over time, config
  signatures (Ed25519, and optionally post-quantum ML-DSA-65 next to it;
  every required algorithm must sign, and trusting a key of an algorithm
  that is not required never rejects a config; see
  [Config signatures and trust](#config-signatures-and-trust)), fail
  static and last-known-good restarts, configs that an older edge can
  still read when they hold a setting it does not know (see [Edges and
  settings they do not know](#edges-and-settings-they-do-not-know)), and
  traffic analytics with numbered edge summaries, so lost summaries are
  counted, and edge send times, so a skewed edge clock is corrected;
- post-quantum hybrid key exchange (ML-KEM) offered first on every TLS
  link, measured on 8 paths (not on the edge admin listener or the
  connector's local origin) and enforceable on the platform's own links
  (see [Post-quantum key exchange](#post-quantum-key-exchange));
- defenses at the edge and the control plane: per-client connection caps,
  HTTP/2 stream limits and a write-stall timeout, bounded tunnel
  handshakes, an admin listener that can serve TLS, DNS response rate
  limiting and cookies, scoped and expiring admin tokens with a
  hash-chained audit log, client-IP headers set by the edge, origin TLS
  failures reported as such, per-pool private origin CAs and per-zone
  HSTS (see
  [Admin tokens and the audit log](#admin-tokens-and-the-audit-log),
  [Edge limits and DNS defenses](#edge-limits-and-dns-defenses),
  [Origins](#origins-client-ip-tls-errors-and-private-cas) and
  [HSTS](#hsts));
- key care: the secret behind the challenge clearance cookies rotates in
  phases without cutting visitors off, and a report lists the keys and
  algorithms the control plane knows of (see
  [Rotating the platform secret](#rotating-the-platform-secret) and
  [The crypto report](#the-crypto-report));
- an incident replay suite (`make replay`) that replays the fault classes
  behind past large outages against an in-process fleet: 19 scenarios.
  The results document records the whole suite at `bbf3c74` (16 of 16
  passed under the race detector). R8c, added since, passed 20 of 20
  race-detector runs together with R1, R1b, R2, R2b, R2c, R8a and R8b.
  R8d (adding ML-DSA-65) passed 3 of 3 race-detector runs and 1 normal
  run when it was added. This revision adds R8e (edges of two versions,
  and settings that only the newer one knows). On it, all 19 passed one
  race-detector run
  ([docs/research/replay-results.md](docs/research/replay-results.md)).

The control plane is a single process with an in-memory store saved to a
JSON file; high availability and other storage engines are on the roadmap
([docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) §5, §8 and §11).

### What the platform is not (yet)

- Highly available: there is one control-plane process and its store is a
  JSON file. Edges keep serving while it is down, but nothing can change.
- A global network: there is no anycast. Proxied names resolve to the edge
  addresses you configure; you provide the edges and their networking.
- DDoS protection: beyond rate-limit rules, per-zone CPU shares,
  per-client connection caps and DNS response rate limiting, there is no
  attack absorption. These bound what one client or prefix can hold or
  reflect; they do not absorb a flood that fills the link.
- A large WAF: the managed ruleset has 51 rules.
- Edge compute, storage or queues: these are research notes only.
- Security-audited: no third party has reviewed the code.
- Able to mix very old and new versions: an edge of this version or a
  later one ignores a setting it does not know, but an edge older than
  this version refuses the whole config that holds one, for all zones.
  Upgrade those edges first (see [the upgrade notes](#for-this-version)).
- Fully safe against a host that answers in place of the control plane. An
  edge with `-trusted-key-file` checks the signatures of an answer before it
  decodes it, so such a host, a mirror for example, cannot change a config,
  and a small answer cannot fill the edge's memory. The host can still keep
  new configs from the edge, halt a rollout and keep a CPU of the edge busy
  (see [Answers that an edge does not
  trust](#answers-that-an-edge-does-not-trust)). An edge without trusted
  keys accepts whatever it is sent. Let edges fetch configs over HTTPS, from
  hosts you trust.
- Proven against Let's Encrypt: the ACME client has been run against Pebble
  only (see [Certificates from Let's Encrypt](#certificates-from-lets-encrypt)).

## Quick start

You need Go 1.27.5 or later (`go.mod` says `go 1.27.5`), `curl` (7.84 or
later), `jq` and, for the DNS query, `dig`. An older `go` command (1.21 or
later) works too: with `GOTOOLCHAIN=auto` (the go command's default) it
downloads go1.27.5 once through the module proxy, checks it against the Go
checksum database and runs it. With `GOTOOLCHAIN=local` it refuses and
stops with "go.mod requires go >= 1.27.5". The Makefile leaves
`GOTOOLCHAIN` to you: the environment, `go env -w`, or your Go
installation's `go.env` (some distribution packages set `local` there;
`go env -w GOTOOLCHAIN=auto` allows the download). Build the binary and
run the control plane and one edge in one process:

```sh
make build             # writes bin/platform
./bin/platform dev     # Ctrl-C stops it
```

`platform dev` keeps its state in `.platform-dev/` (the admin token, a
config signing key, the store, the dev CA certificate and the edge's
last-known-good config) and keeps it across restarts. It prints where it
listens:

| Listener   | Address          |                                             |
|------------|------------------|---------------------------------------------|
| API        | `127.0.0.1:8000` | admin token in `.platform-dev/admin-token`  |
| edge HTTP  | `127.0.0.1:8080` |                                             |
| edge HTTPS | `127.0.0.1:8443` | dev CA certificate in `.platform-dev/devca.pem` |
| edge DNS   | `127.0.0.1:5353` | UDP and TCP                                 |
| edge tunnel| `127.0.0.1:7844` | for connectors (server name `localhost`)    |
| edge admin | `127.0.0.1:9090` | `/readyz`, `/metrics`; `/status` needs the admin token |

Every listener has a flag (`platform help dev`); proxied names resolve to
127.0.0.1 and zones are delegated to `ns1` and `ns2.platform.test`.

In a second terminal, start an origin (any HTTP server on 127.0.0.1:3000
will do):

```sh
SITE=$(mktemp -d) && echo 'hello from the origin' > $SITE/index.html
python3 -m http.server 3000 --bind 127.0.0.1 --directory $SITE &
```

Then create a zone, a proxied record, a pool and a route through the API:

```sh
TOKEN=$(cat .platform-dev/admin-token)
API=http://127.0.0.1:8000/api/v1

# 1. A zone. ssl_mode "flexible": the edge talks plain HTTP to origins.
ZONE=$(curl -s -H "Authorization: Bearer $TOKEN" \
  -d '{"name":"example.test","settings":{"ssl_mode":"flexible"}}' $API/zones | jq -r .id)

# 2. A proxied record: DNS answers with the edge's address and the edge
#    proxies HTTP(S) for the name.
curl -s -H "Authorization: Bearer $TOKEN" \
  -d '{"name":"www","type":"A","content":"192.0.2.10","proxied":true}' $API/zones/$ZONE/dns_records

# 3. A pool holding the origin.
POOL=$(curl -s -H "Authorization: Bearer $TOKEN" \
  -d '{"name":"local","origins":[{"name":"o1","address":"127.0.0.1","port":3000}]}' $API/pools | jq -r .id)

# 4. A route sending www.example.test to the pool. Every write returns the
#    config revision it created in X-Config-Revision.
REV=$(curl -s -o /dev/null -w '%header{x-config-revision}' -H "Authorization: Bearer $TOKEN" \
  -d "{\"host\":\"www.example.test\",\"pools\":[\"$POOL\"]}" $API/zones/$ZONE/routes)

# 5. Wait until every edge runs that revision.
curl -s -H "Authorization: Bearer $TOKEN" "$API/config/status?wait_rev=$REV&timeout=10s" \
  | jq '.edges[] | {edge_id, applied: .applied.rev}'
```

Now ask the edge, as a resolver and a browser would:

```sh
dig @127.0.0.1 -p 5353 +norecurse www.example.test A      # 127.0.0.1, the edge
curl --resolve www.example.test:8080:127.0.0.1 http://www.example.test:8080/
curl --resolve www.example.test:8443:127.0.0.1 --cacert .platform-dev/devca.pem \
  https://www.example.test:8443/                           # certificate from the dev CA
curl http://127.0.0.1:9090/readyz
```

Both requests print `hello from the origin`; the response headers carry
`Edge-Cache-Status` and `X-Edge-Request-ID`. If your environment sets an
HTTPS proxy, add `--noproxy '*'` to the `curl` commands. Stop the origin
with `kill %1`; delete `.platform-dev/` to start from scratch.

The API is described in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md):
§7 lists the endpoints (records of every type, routes by path prefix,
pools, zone settings with `PATCH /zones/{id}/settings`, cache and security
rules, tunnels), §4 the objects (pools with health checks, `health_check`,
and passive ejection, `outlier`) and §6 the flows behind node enrollment
and the rollout endpoints.

## Control plane and edges as separate processes

Production runs `platform control` once and `platform edge` on every edge
host. Edges enroll with a join token (single use by default), then
authenticate with their own node token, which they rotate; configs are
signed and edges verify them. Everything below runs on one machine on the
same loopback ports as `platform dev`, so stop that first:

```sh
PLATFORM=$PWD/bin/platform
cd "$(mktemp -d)"

# A config signing key (signing-key, mode 0600) and its public key for
# the edges (signing-key.pub).
$PLATFORM keygen -out signing-key

# The admin token: secrets are only ever read from files.
(umask 077; head -c 32 /dev/urandom | base64 > admin-token)

mkdir cp
$PLATFORM control -store-file cp/store.json -admin-token-file admin-token \
  -signing-key-file signing-key -dev-ca -origin-allow-loopback \
  -edge-addr 127.0.0.1 -platform-zone platform.test \
  -nameserver ns1.platform.test=127.0.0.1 -nameserver ns2.platform.test=127.0.0.1 &
CONTROL=$!
```

`-dev-ca` issues certificates from a development CA and writes its
certificate to `cp/devca.pem`, next to the store (also served at
`GET /api/v1/dev_ca`). `-origin-allow-loopback` lets you save pools with
127.0.0.1 origins without a warning: the control plane mirrors the edges'
origin dial policy, and edges refuse loopback origins unless they run with
the same flag.

Create a join token and start an edge with it. The edge saves its node
identity in its state directory and reuses it at the next start (the
join token is single-use: once the identity is saved, `-join-token-file`
is no longer read and the file may be deleted). The edge is then known by
its node ID (`nd_...`); `-edge-id` becomes the node's name. The `-admin`
listener serves `/status` and `/debug/*`; on a non-loopback address the
edge refuses to start without `-admin-token-file`:

```sh
API=http://127.0.0.1:8000/api/v1
(umask 077; curl -s -H "Authorization: Bearer $(cat admin-token)" -d '{"description":"edge-a"}' \
  $API/join_tokens | jq -r .token > join-token)

$PLATFORM edge -control http://127.0.0.1:8000 -edge-id edge-a \
  -join-token-file join-token -trusted-key-file signing-key.pub -state-dir edge-a \
  -http 127.0.0.1:8080 -https 127.0.0.1:8443 -dns 127.0.0.1:5353 -tunnel '' -admin 127.0.0.1:9090 \
  -origin-allow-loopback &
EDGE=$!
```

**While the edge enrolls.** Until enrollment succeeds the edge serves
no DNS, HTTP or tunnel traffic. Its HTTP, HTTPS, DNS and tunnel ports
are already bound and accept TCP connections without answering, so use
`/readyz` on the admin address, not a TCP check, to tell whether the
edge serves. An edge with `-admin` (and a join token, no saved
identity) already answers on its admin address, with
the admin listener's TLS (`-admin-cert-file`, `-admin-key-file`) and
token (`-admin-token-file`). This is new in this revision; before, an
edge that could not enroll answered nothing at all:

| Path | While enrolling |
|---|---|
| `/livez` | 200 `{"live": true}` |
| `/readyz` | 503, `reason` `enrolling with the control plane (N attempts)` or, after a failure, `enrolling with the control plane: N attempts failed, the last one: <class>` (the class only, never the error text) |
| `/metrics` | `edge_ready 0`, `edge_alarms`, `edge_enrolling 1`, `edge_enrollment_attempts_total`, `edge_enrollment_failures_total{class}` (only classes that failed are listed), `edge_tls_handshakes_total{path,group}` (the enrollment requests' `control_client` handshakes) |
| `/status` | needs `Authorization: Bearer <admin token>` when a token is configured (401 without it); `{"phase":"enrolling", "ready":false, "ready_reason", "alarms", "enrollment":{"attempts", "failures", "last_class", "last_error" (at most 512 bytes), "last_attempt", "next_attempt", "control_kex"}}` |

Any other path, `/debug/*` included, is 404, and a request carrying the
edge proxy's headers is 403. The alarms are
`enrollment_failed:<class>` for the last failed attempt,
`control_kex_refused` when that class is `kex_refused`, and
`admin_plaintext` as usual. The classes are `kex_refused` (only with
`-control-kex require`: any TLS handshake failure with the control
plane other than a certificate error, a refused hybrid most often, but
also a TLS handshake timeout or a non-TLS answer; under `require` these
never show as `tls` or `timeout`), `certificate`, `tls`, `proxy` (the
proxy is unreachable, its TLS handshake failed, it answered CONNECT
with anything but 200, or a SOCKS5 failure), `dns`, `connect`,
`timeout`, `http_status` (429 or 5xx) and `other`. Each failed attempt
of these classes is logged at WARN `enrollment failed; retrying`
(`err`, `class`, `attempt`, `in`), at most once per class every 30s (a
new class is logged at once; `unlogged_failures` counts the lines left
out), and retried with backoff from 1s to 30s. A final answer is not
retried: a refused join token (401: invalid, expired or used up) or any
other answer status but 429 and 5xx (an intermediary's 403 or 404, say),
and a malformed answer, end enrollment at once. The status server
closes and `platform edge` exits 1 with `edge: assemble: enrollment
failed: ...`. Only transport errors and 429 or 5xx answers (class
`http_status`) are retried. On success the edge's own admin
server takes over the same address (the `edge_enrolling` and
`edge_enrollment_*` metrics then disappear); SIGTERM stops the edge at
once (`edge stopped before it enrolled`, exit 0). There is no
`/healthz` on the edge; use `/livez` for liveness.

**Seed hold.** Revisions roll out in stages (the `normal` lane: a canary,
then 10%, 50% and 100% of the edges, baking 2 minutes after each stage
but the last; see `-rollout-lane`). At a first start, or at a restart
without the saved rollout state (`-rollout-state-file`, by default next
to the store), the control plane waits one report round
(`-rollout-seed-wait`, 30s) to learn which revision the edges run. When
they run none of this store's revisions, as here, it cannot tell which
revision is safe, so it holds every edge on what it runs (nothing, for a
new edge) and logs `rollout: SEED HOLD`. An operator approves the latest
revision once; it then reaches every edge at once:

```sh
curl -s -H "Authorization: Bearer $(cat admin-token)" $API/config/rollout \
  | jq '{phase, stable, latest, seed_hold}'
curl -s -H "Authorization: Bearer $(cat admin-token)" \
  -d "{\"rev\": $(curl -s -H "Authorization: Bearer $(cat admin-token)" $API/config/rollout | jq .latest)}" \
  $API/config/rollout/approve | jq '{phase, stable}'
```

From then on, each change rolls out through the stages
(`GET /api/v1/config/rollout` shows where it is) and a change past the
size guards waits for `POST /api/v1/config/rollout/approve`. The canary
(here the only edge) gets a revision at once, but the rollout completes
only after three 2-minute bakes, and newer revisions wait until it has
(one API call can make several revisions: a new zone's certificate is
one). After a control-plane restart no stage starts before the report
round is over, and each stage starts from the edges live at that moment,
whichever reconnected first: the canary stage targets the live edges of
the `canary` cohort (enrolled nodes get theirs from the registry, others
from `platform edge -cohort canary`) or, if none of them has reported
yet, the first live edge by rollout order, which stands in until a canary
edge reports and is then sent back to the stable revision. Set
`-rollout-seed-wait` to at least the edges' report interval (15s) plus
their reconnect backoff, so that the canary is back before the first
stage starts.

To try changes without waiting, restart the control plane with
`-rollout-lane immediate`: every revision then reaches every edge within
seconds and there is no seed hold. The rollout state saved in `cp/` keeps
the approved revision:

```sh
kill $CONTROL; wait $CONTROL
$PLATFORM control -store-file cp/store.json -admin-token-file admin-token \
  -signing-key-file signing-key -dev-ca -origin-allow-loopback -rollout-lane immediate \
  -edge-addr 127.0.0.1 -platform-zone platform.test \
  -nameserver ns1.platform.test=127.0.0.1 -nameserver ns2.platform.test=127.0.0.1 &
CONTROL=$!
```

The quick start's API calls (with `TOKEN=$(cat admin-token)`), `dig` and
plain-HTTP `curl` then work unchanged against these two processes; the
edges in `config/status` are listed by node ID. For HTTPS, trust the dev
CA written next to the store:

```sh
curl --resolve www.example.test:8443:127.0.0.1 --cacert cp/devca.pem \
  https://www.example.test:8443/
```

Stop both processes with `kill $EDGE $CONTROL`. The control plane's state
stays in `cp/`, the edge's (its node identity and, once a revision has run
for a minute without faults, its last-known-good config) in `edge-a/`.

## Certificates from Let's Encrypt

Without `-dev-ca`, the control plane issues certificates from an ACME CA
such as Let's Encrypt. It needs:

- **The ACME flags** on `platform control`: `-acme-directory URL`,
  `-acme-account-key-file FILE` (created, mode 0600, on first start if
  missing; keep one per directory) and optionally `-acme-email`. With only
  `-acme-directory`, ACME is the default issuer (`-default-issuer`); a zone
  can also choose with its `cert_issuer` setting (`devca` or `acme`).
- **Zones delegated to the platform.** Each zone lists the nameservers it
  must be delegated to (`nameservers` on `GET /api/v1/zones/{id}`), chosen
  from `-nameserver host=IP` (repeatable). Those host names must resolve on
  the internet to edges' DNS listeners; when they lie in `-platform-zone`
  the edges answer for them, so delegate the platform zone to them, with
  glue, at its registrar. Set `-delegation-resolver host:port` (a
  recursive resolver): without it no zone ever becomes active.
- **Edges reachable on the standard ports**: DNS on 53 (UDP and TCP, for
  dns-01 and delegation), HTTP on 80 (http-01) and HTTPS on 443. These are
  the `platform edge` defaults (`-dns :53 -http :80 -https :443`).

Start with the staging directory, whose certificates browsers do not
trust but whose rate limits are generous, and switch to production once
issuance works:

```sh
$PLATFORM control -store-file cp/store.json -admin-token-file admin-token \
  -signing-key-file signing-key \
  -listen 0.0.0.0:8443 -tls-cert-file cp/api.pem -tls-key-file cp/api-key.pem \
  -acme-directory https://acme-staging-v02.api.letsencrypt.org/directory \
  -acme-account-key-file cp/acme-staging.pem -acme-email ops@example.com \
  -delegation-resolver RESOLVER:53 -platform-zone example.net \
  -nameserver ns1.example.net=EDGE_IP -nameserver ns2.example.net=EDGE_IP2 &
```

(production: `https://acme-v02.api.letsencrypt.org/directory`, with its own
account key file).

The edges run on other hosts, so the API listens on a public address,
with TLS (`cp/api.pem` and `cp/api-key.pem`: a certificate for the
control plane's host name, from any CA). Start each edge with `-control
https://CP_HOST:8443` (and `-control-ca-file` if that CA is private) and
`-addr` set to its public IP (EDGE_IP, EDGE_IP2): enrolled edges add
their addresses, and proxied names resolve to them. `-edge-addr IP` on
`platform control` adds a static address instead, which the health feed
never withholds.

How issuance proceeds:

- A new zone is `pending` until the delegation check sees it delegated
  (after 1, 5 and 15 minutes, then hourly; `POST
  /api/v1/zones/{id}/activation_check` checks now). Its automatic `[apex,
  *.apex]` certificate is created when it becomes active and is validated
  with dns-01, answered by the edges' DNS.
- Before that, certificates for single names can be issued with http-01,
  answered by the edges on port 80: `POST /api/v1/zones/{id}/certificates
  {"type":"managed","hostnames":["www.example.com"]}`. The CA resolves the
  names through the zone's current public DNS (at its present provider),
  not through the platform's, so they must resolve there to an edge
  address. The edges serve the challenge whether or not the platform has
  a record for the name; serving the name afterwards needs a proxied
  record. A wildcard waits for the delegation.
- Challenges reach every edge through a fast rollout lane (the canary,
  then every edge, without bakes), after any change already rolling out;
  the CA is told to validate only once every live edge serves them.
- Certificates renew when two thirds of their lifetime has passed.

How to watch it:

- `GET /api/v1/zones/{id}/certificates`: each certificate's `status`
  (`pending`, `active`, `failed`, `expired`), `attempts`, `next_try` and
  `last_error` (the CA's reason, or `waiting for the zone to be delegated
  to the platform's nameservers: ...` for a wildcard in a pending zone).
- Failed attempts are retried from 1 minute, doubling, up to 24 hours (or
  when the CA's `Retry-After` says). From the third failure in a row, the
  control plane logs `certificate issuance failed` at ERROR and lists the
  certificate in the `warnings` of `GET /api/v1/config/status`. When the
  zone becomes active, its ACME certificates are retried at once.
- Edges raise the `cert_expiring:<id>` alarm before a served certificate
  expires (7 days ahead, or a quarter of its lifetime ahead if that is
  longer, the quarter capped at 30 days) and `cert_expired:<id>` if one is
  served expired.

For a private ACME CA (step-ca, or Pebble for tests), add `-acme-ca-file
FILE`: the CAs in that PEM file alone verify the directory's TLS
certificate (default: the system roots). A file without a PEM certificate
stops the control plane before any account key is created.

This flow was run with the `platform` binaries against Pebble (http-01 for
a name in a pending zone; dns-01 for the automatic and wildcard
certificates after activation) and is covered by
`internal/e2e/acme_pebble_test.go` (set `PLATFORM_PEBBLE` to a Pebble
binary). It has not yet been run against Let's Encrypt itself.

### Replacing the ACME account key

The key in `-acme-account-key-file` can be replaced while the control
plane runs (RFC 8555 account key rollover): the account, its URL and
every certificate stay as they are, and nothing at the edges changes.
Replace it when the file may have leaked, or from time to time. It is an
API call; there is no command for it.

```sh
curl -s -H "Authorization: Bearer $TOKEN" $API/acme_account | jq .
curl -s -H "Authorization: Bearer $TOKEN" -X POST $API/acme_account/rollover \
  -d '{"expect_key_thumbprint":"THUMBPRINT_FROM_ABOVE"}' | jq .
```

`GET /api/v1/acme_account` (any token that may read globally) shows
`configured`, `account_url` (known after the first issuance or rollover),
`key_type`, `key_thumbprint`, `rollover_available`, `pending`,
`unresolved_since`, `unresolved_error` and the last rollover of this
process. `POST .../rollover` needs an admin token. Its body is optional;
with `expect_key_thumbprint`, a repeated request answers 409
`acme_key_changed` instead of replacing the key again. A success is 200
with `outcome` `rolled_over`, both thumbprints and `warnings`.

**Then store the new key file where you keep the old one** (a secret
store, a provisioning template). Restoring the old file makes the CA
treat its key as unknown, and a new account is registered.

The control plane writes the new key to `<key file>.pending` (mode 0600)
before it asks the CA, and renames it over the key file once the CA has
agreed, so a crash or a lost answer never loses the account:

- If the outcome is not known, the answer is 503
  `acme_rollover_unresolved`, the pending file stays, and the control
  plane asks the CA at start and then every minute which key it knows. It
  settles on that one, and gives a pending key up only 5 minutes or more
  after the attempt. Meanwhile it registers no account; issuance goes on
  with the current key while the CA still knows it.
  `GET /api/v1/config/status` warns `acme_account_key_rollover_unresolved`
  as long as the outcome is open: after a failed check, during the
  5-minute wait, before the first check after a restart, and when the
  pending file cannot be read or used. Such a file is kept (fix its
  permissions; no restart is needed). A pending file that was read whole
  and holds no key never reached the CA: it is removed, with an ERROR
  line.
- The control plane does not start when the key file is missing but its
  `.pending` file exists. Restore the key file, or move the pending key to
  it if the CA holds that key for the account.
- Other refusals: 404 `not_configured` (no `-acme-directory`), 409
  `rollover_unavailable` (the key file is missing, a symbolic link or not
  a regular file, its directory is not writable, or the CA has no account
  for the key yet), 409 `acme_rollover_in_progress`, 502 `acme_ca_error`
  (the CA refused, or could not be asked about the account first; nothing
  changed) and 504 `timeout` (the request waited 2 minutes for a
  registration or a check with the CA that was already running; nothing
  was sent).

## Admin tokens and the audit log

`platform control` reads its API tokens from `-admin-token-file`
(repeatable). Each file is either **legacy**, one admin token as in the
example above, or **v2**: one JSON object per line, one token per line.
`platform token new` prints a token and its line:

```sh
$PLATFORM token new -name ci-deploy -role editor -zones zn_abc123 -expires 720h
```

Line 1 is the token (`plt_` and 43 more characters; it is shown once and
stored nowhere, so give it to its user), line 2 the line to add to a token
file (`expires` is now plus `-expires`, in UTC); a hint goes to stderr.
Only the token's SHA-256 is in the file:

```
{"name":"ci-deploy","sha256":"<64 hex digits>","role":"editor","zones":["zn_abc123"],"expires":"2027-01-13T05:39:03Z"}
```

| Role | May |
|---|---|
| `viewer` | read; with `zones`, only those zones |
| `editor` | read and change its zones only (records, routes, certificates, rulesets, access, service tokens, settings, purges); needs `zones` |
| `operator` | read and change every zone and the global objects: pools, lists, tunnels, creating and deleting zones |
| `approver` | read, and approve or abort rollouts |
| `admin` | everything, including join tokens and nodes |

A token limited to zones (a viewer with `zones`, every editor) reaches
only its zones' routes and `GET /api/v1/zones`, which lists only its
zones; every other route, global reads included, answers 403 `forbidden`.
It may use a global list or pool in its zones' rules and routes only when
the object is shared with the zone (see
[Sharing lists and pools with zones](#sharing-lists-and-pools-with-zones)).
A missing or unknown token gets 401 `unauthorized`, an expired one 401
`token_expired`. The file rules:

- A file is v2 when its first line that is neither blank nor a `#` comment
  starts with `{`. In a v2 file, blank and `#` lines are ignored. A UTF-8
  byte order mark at the start is ignored in both formats.
- `name`: 1-64 characters of `a-z`, `0-9`, `.`, `_` and `-`, unique across
  the files. `zones`: only for viewers and editors, at most 100. A global
  viewer leaves `zones` out: an empty list is an error, never "all zones".
  `expires` (RFC 3339) is optional.
- A legacy token must be printable ASCII without spaces, quotes, braces or
  brackets (hex, base64 and `plt_` tokens are); anything else is an error,
  so a damaged v2 file can never become an admin token. A legacy token
  shorter than 32 characters is logged as a warning.
- A legacy file is one token line and nothing else: blank lines around it
  are allowed, comments are not (a `#` line next to the token is an
  error). A legacy token must not start with `#`: the file would read as
  comments only, a file with no token.
- A file that is empty, blank or only comments holds no token; that is not
  an error.
- At start, a missing, unreadable, malformed or non-regular file (a FIFO,
  a device, a directory: `not a regular file`), a name or sha256 in two
  files, or more than 1000 tokens stops the control plane (exit 1,
  `assemble: api: admin token file <path>: <error>` for a file).
- Zero tokens is a state, not an error: files that hold no token start,
  with a WARN `the admin token files hold no token: every API call with a
  token from them gets 401 until a file holds one (admin_tokens_empty)`.
  Every call with a token from the files then gets 401; a token added
  later works within one poll.

The files are checked every `-admin-token-reload` (default 5s; 0: never):
a file is read again when its modification time or size changed, and at
every poll while it fails. **Each file is applied on its own**, so a
damaged file never holds back another file's changes:

- a file that parses replaces its tokens at that poll (log `admin tokens
  reloaded`, audit `token_reload`);
- a file that cannot be read or parsed **keeps the tokens it had in use**
  until it parses again (fail static). The control plane logs once an
  ERROR `admin token file cannot be loaded: it keeps the tokens it had in
  use and is read again at every poll (admin_tokens_stale)` with the file
  and the error (never its content), audits `token_reload_failed`, and
  lists the file in the `warnings` of `GET /api/v1/config/status` until it
  loads (then INFO `admin token file loads again (admin_tokens_stale
  cleared)`);
- a deleted file revokes its tokens (WARN `admin token file is gone: its
  tokens are revoked`).

Names and sha256 digests are unique across the files. At a reload, a
token whose name or sha256 another file holds is refused (401) unless it
was already in use with it: the token in use keeps working, the newcomer
is refused, and when neither was in use both are. A damaged file keeps
its names and digests reserved, so the clash stays refused until that
file loads without them or is deleted. Refusals are logged at ERROR
(`admin tokens refused: ... (admin_tokens_conflict)`), audited, and listed
in `config/status` (at most 10 lines, then one `... and N more admin
tokens refused` line); the log says `admin token conflict
resolved` when they end. A reload that would take the files past 1000
tokens applies only removals in the files that add tokens; their
additions wait (`admin_tokens_stale`). So, without a restart:

- **rotate** a token: add a line for the new token under a new name (for
  example `ci-deploy-2`), wait one poll and check the log for `admin
  tokens reloaded`, hand out the new token, then remove the old line. A
  legacy file holds one token, so it cannot hold the old and the new one
  at once: move to a v2 file first;
- **revoke** a token: remove or comment out its line; the revocation takes
  effect at the next poll, whatever the other files' state. Emptying a
  legacy file (or removing a v2 file's last line) revokes too;
- **revoke a file**: empty it, comment out every line, or delete it; its
  tokens are revoked at the next poll. An emptied file starts as a file
  with no token; a deleted one makes the next start fail until its
  `-admin-token-file` flag is removed.

A reload may leave no token at all: WARN `admin tokens reloaded: the
token files hold no token in use; ... (admin_tokens_empty)`, and every
call with a token from the files gets 401 until a file holds one. A
restart in that state starts only if every file exists and loads, holding
no token (empty, blank or comments only). If the zero came from a deleted
file, a file that cannot be loaded, or a name or sha256 held in two
files, the restart fails: a start treats those as errors (see above).
Reading `config/status` needs a
token, so with zero tokens the WARN log line is the signal. An editor
that rewrites a file in place can show a poll a momentarily empty file:
its tokens get 401 until the next poll (fail closed).

Tokens are logged as expiring within 7 days of `expires`, at most once a
day each.

**The audit log.** Every API call that changes something, every refused
call (401, 403), every enrollment and node token rotation, and every
token reload is appended to `audit.jsonl` next to `-store-file`
(`-audit-log`; mode 0600): one JSON line each, synced to disk, holding
the hash of the line before. A change is written down before it runs:
when that fails (full disk, broken file), the call gets 503
`audit_unavailable` and changes nothing; reads keep working. Request
bodies and tokens are never written. Refused calls are recorded at most
10 a second (bursts of 20); the rest are counted in the next entry's
`dropped`. A refused call's line stays within 1 KiB whatever the request
(its fields are capped as written, and an unusual method is recorded as
`OTHER`), so sustained refusals take about 8.4 hours to fill 256 MiB;
other entries' strings are capped at 2048 bytes as written.

When a write would take the file past `-audit-log-max-bytes` (default
256 MiB, at least 1 MiB), it is renamed to `audit.jsonl.1` and a new file
continues the chain; the control plane logs a WARN `audit log rotated;
the new file continues the chain`. The log never replaces an existing
`.1`: **archive it (move it away) after every rotation.** If `.1` is still
there when the new file fills up, every change is refused with 503 until
it is moved.

Check a log with `platform audit verify`:

```sh
$PLATFORM audit verify -file cp/audit.jsonl
# ok entries=9 first_seq=1 last_seq=9 last_hash=69a00aaa...
```

An edited byte breaks the chain at its line: stderr `platform audit
verify: <file>: chain broken at line N: <reason>`, exit 1. A file that
continues another one starts from that file's last hash: verify the
oldest archived file first, then each newer one with `-prev <the
previous file's last_hash>` (archive, then `.1`, then the current file).
The chain has no key, so someone who can write the file can rewrite it
whole: keep the last hash, which the control plane logs at start (`audit
log opened`), at each rotation and at stop (`audit log closed`),
somewhere else.

`platform dev` has no token files and no audit log: one admin token, as
before.

## Sharing lists and pools with zones

Lists and pools are global objects. A zone-scoped token (every editor,
and a viewer with `zones`) may use one in its zones' rules, routes and
rule tests only when the object is shared with the zone, through its
`zones` field:

- zone IDs (`zn_` followed by `a-z`, `0-9` or `_`, at most 64
  characters), at most 100 of them (beyond that, share with `["*"]`);
- `["*"]`: every zone, zones created later included (`"*"` stands
  alone);
- `[]`: no zone. **This is the default of a new list or pool**, so share
  each new one before zone tokens can use it.

Values are trimmed, sorted and de-duplicated on write. Global viewers,
operators, admins, legacy tokens and the platform itself are not limited.
Change the sharing with `PATCH` (the `global_write` permission: operator
or admin; a zone token gets 403, audited as an `auth_failure`):

```sh
curl -s -X PATCH -H "Authorization: Bearer $TOKEN" -d '{"zones":["zn_abc123"]}' \
  $API/lists/$LIST | jq '{zones, used_by}'
curl -s -X PATCH -H "Authorization: Bearer $TOKEN" -d '{"zones":["*"]}' \
  $API/pools/$POOL | jq .zones
```

- The body is `{"zones": [...]}` and nothing else: an unknown field is
  400, a missing or null `zones` is 422 `required: zone IDs, ["*"] for
  every zone, or [] for none`. `If-Match` is optional (412 on a version
  mismatch). The answer is the list with `used_by`, or the pool with
  `warnings`, with `ETag` and `X-Config-Revision`. A PATCH that changes
  nothing writes nothing; every PATCH is audited (intent and outcome).
- `POST /lists` and `POST /pools` accept `zones`. On `PUT`, an absent or
  null `zones` keeps the sharing and a given one is checked as for
  `PATCH`. `GET` of lists (the summaries too) and pools shows `zones`.
- Errors (422 `validation_failed`) name the element by its position in
  the request: `zones[i]: unknown zone "zn_..."` (only zones newly added
  are checked), `zones[i]: "*" shares with every zone: list no zone ID
  with it`, `zones[i]: "x" is not a zone ID (want zn_..., or ["*"] for
  every zone)`, `zones: lists N zones; the limit is 100 (share with every
  zone with ["*"])`.
- Unsharing a zone whose stored rules or routes use the object is 409
  `in_use`: `in use: list $<name> is referenced by the rules of zone
  zn_x (a.test), which the new sharing leaves out; remove those
  references first, or keep sharing with the zone` (for a pool: `in use:
  pool <id> (<name>) is used by the routes of zone ...`; at most 10 zones
  are named, then `and N more`).
- Sharing does not reach the edges: the compiled config is unchanged,
  though a sharing write bumps the store revision.

What a zone-scoped token gets for a list or pool not shared with its zone
is what it gets for one that does not exist:

- `PUT` (and `?dry_run=true`) of `/zones/{zone_id}/rulesets/{phase}`: a
  rule the write adds or changes that names such a list is 422
  `validation_failed` on `rules[i].expression`, `rule <id>: unknown list
  $<name> (line L, column C)`, byte for byte the answer for a missing list,
  with the same store lookups. A rule the write keeps unchanged (the ID
  and expression of a stored rule of that phase, typically an operator's)
  keeps its lists: it may stay, move, be disabled or enabled, or change
  its action.
- `POST /zones/{zone_id}/rulesets/test`: a rule naming such a list
  evaluates as with an unknown list (`unknown`, error `unknown list
  $name`, no terminating rule), whatever `client_ip` is sent.
- `POST` and `PUT` of `/zones/{zone_id}/routes`: such a pool is 422
  `unknown pool "<id>"`; a `PUT` keeps the pools the route already uses.
- A refused reference pins nothing: deleting the list or pool is not
  blocked by a zone token's attempts.

What it does not stop: that both answers take the same time rests on the
code doing the same lookups, not on a measurement; an editor that changes
the action of a kept operator rule (log to block, for example) makes the
edge act on list membership for that rule's operator-written expression;
an operator or admin can still write a rule or route in a zone that names
an object not shared with it, and such a reference does not block
unsharing; and deleting a zone leaves its ID in the sharing of lists and
pools until it is changed.

## Edge limits and DNS defenses

`platform edge` bounds what one client can hold and what its DNS server
reflects. The defaults suit most edges. Negative values are usage errors
(exit 2), as are 0 for `-http2-max-streams`, `-tunnel-preauth-max` and
`-tunnel-preauth-per-ip`, `-http2-max-streams` above 1000, `-dns-rrl-rate`
above 10000, more than 1000 prefixes in `-conn-limit-exempt` or
`-dns-rrl-exempt`, and the admin flag combinations the table rules out:

| Flag | Default | |
|---|---|---|
| `-max-conns N` | 32768 | open HTTP and HTTPS connections in all. At the cap new ones wait in the listen backlog; from 90% keep-alives are off and idle connections are closed (0: no cap) |
| `-max-conns-per-ip N` | 512 | open HTTP and HTTPS connections per client IPv4 address or IPv6 /64, and 4 times that per IPv6 /48; more are reset (0: no cap) |
| `-conn-limit-exempt CIDR` | none | client prefixes exempt from the per-client caps, here and at the tunnel listener (not from `-tunnel-preauth-max` or its fair eviction): a CGNAT range, a load balancer, connectors behind one NAT (repeatable, at most 1000) |
| `-response-write-idle-timeout D` | 60s | fail a response whose write to the client stalls this long (slow read, HTTP/2 zero window); time between writes (SSE, long polls) is not counted (0: off) |
| `-http2-max-streams N` | 100 | concurrent streams per HTTP/2 visitor connection (1 to 1000) |
| `-tunnel-preauth-max N` | 1024 | tunnel connections in their TLS handshake or hello at once; one more takes the oldest slot of the client IPv4 address or IPv6 /48 holding the most (if it holds 2 more than the newcomer's), else it is reset |
| `-tunnel-preauth-per-ip N` | 4 | the same per client IPv4 address or IPv6 /64 (4 times that per IPv6 /48) |
| `-dns-rrl-rate N` | 20 | UDP responses per second per client prefix (/24, /56) and response class, and 10 times that per prefix in all (0: off; at most 10000) |
| `-dns-rrl-slip N` | 2 | answer every Nth rate-limited response with a truncated reply (TC=1), so a real resolver retries over TCP (0: drop them all) |
| `-dns-rrl-exempt CIDR` | none | client prefixes never rate-limited, such as a known resolver (repeatable, at most 1000; loopback is always exempt) |
| `-dns-cookies` | true | DNS cookies (RFC 7873); a client returning a valid server cookie is not rate-limited |
| `-dns-udp-inflight N` | 4096 | UDP queries answered at once; more are dropped unanswered (0: unlimited) |
| `-admin-cert-file`, `-admin-key-file` | none | serve the admin listener over TLS (1.2 or later); they go together and need `-admin` |
| `-admin-insecure-plaintext` | off | acknowledge a plain-HTTP admin listener on a non-loopback address (a TLS proxy in front); excludes `-admin-cert-file` |

TCP DNS is never rate-limited. A tunnel connection must finish its TLS
handshake and hello within 5s. The edge logs its effective limits at
start (`connection limits`) and each client it refuses over a cap at
WARN, with the prefix to exempt (each at most once a minute, at most 16 a
minute). An admin listener serving plain HTTP on a non-loopback address
without `-admin-insecure-plaintext` logs a warning and raises the
`admin_plaintext` alarm.

**Tunnel pre-auth.** A tunnel connection holds one of the
`-tunnel-preauth-max` slots from its accept until its hello is
authenticated (the slot is given back then, before the reply and the
HTTP/2 setup). A handshake that fails (TLS, no ALPN, a bad or missing
hello, an unknown tunnel, a bad secret or key, the per-tunnel connection
limit)
now gives its slot back before the connector can see the refusal line or
the close (a TLS alert sent inside a failing TLS handshake still reaches
the connector first; the slot is back before the close), so a connector
that redials at once finds the slot free (with every slot taken, that
redial could be reset before). When every slot is taken, a new connection whose client
group (IPv4 address or IPv6 /48) holds n slots takes the oldest slot of
the group holding the most, if that group holds at least n+2 (fair
eviction): the evicted connection is reset and its connector retries.
Otherwise the newcomer is reset. A group holding one slot is never
evicted, so a reconnect storm after an edge restart still completes its
handshakes. Exempt prefixes (`-conn-limit-exempt`) skip only the
per-address and per-/48 caps: they are grouped and evicted like any
other, so one exempt address cannot hold every slot either, and
connectors behind one NAT, exempt or not, can lose their oldest handshake
to eviction while every slot is taken. Each eviction counts in
`edge_conn_refused_total{listener="tunnel",reason="preauth_evicted"}`,
feeds the `conn_limited:tunnel` alarm like the other refusals, and is
logged with the usual refusal WARN line (`client` is the evicted group,
`limit` the `-tunnel-preauth-max` value; the line's advice to exempt the
prefix does not help an exempt group). Memory: a pre-auth connection
costs the edge about 11 KiB idle and up to about 35 KiB in or after an
ordinary handshake. A client can make a pre-auth connection cost about
570 KiB: it completes the ServerHello, then sends all but the last byte
of a 256 KiB handshake message (a Certificate message, which crypto/tls
accepts up to 256 KiB once the version is negotiated, even when it did
not ask for one) and stalls until the 5s pre-auth timeout. A 64 KiB
ClientHello stalled one byte short costs about 175 KiB. So the default
1024 slots can take about 570 MiB (about 140 MiB at the old 256), plus
kernel socket buffers. What it does not stop: 1024 distinct groups (IPv4 addresses or
IPv6 /48s) each holding one idle connection, redialled within the 5s
(about 205 connections a second in all), still keep new connectors out;
raise `-tunnel-preauth-max` (memory as above) if that matters.

**Tunnel HTTP/2.** The edge and the connector now run Go's own HTTP/2
(net/http) on the authenticated tunnel connection instead of the
deprecated `golang.org/x/net/http2` server and client. There is no new
flag, metric, endpoint or alarm, and the settings on the wire are the
same (the connector allows 250 concurrent streams per connection; the
edge still pings every connection every 15s and removes one whose ping
is not answered within 15s, so a dead or deaf connector is detected
within 30s, logged as before at INFO `tunnel connector detached` with
`reason="ping failed: ..."`). What operators can see:
- A tunnel connection at the connector's 250-stream limit no longer
  counts as down: when no connection of the tunnel has a free stream,
  further requests wait on it (counting against the 100s response-header
  timeout). Before, the 251st concurrent request got 502 and the full
  connection was drained and redialled.
- The connector checks HTTP/2's TLS requirements before it sends its
  hello, so the tunnel secret never crosses TLS that HTTP/2 forbids. It
  logs WARN `tunnel connection failed` with `edge negotiated cipher
  suite <name>, which HTTP/2 prohibits` and retries with backoff
  (possible only against a TLS 1.2 peer that is not this platform's
  edge; the connector already refuses TLS below 1.2 in the handshake,
  and the platform's edge negotiates TLS 1.3). On TLS 1.2
  only the ECDHE ECDSA or RSA suites with AES-128-GCM, AES-256-GCM or
  ChaCha20-Poly1305 pass; TLS 1.3 always does. Before, the hello (with
  the secret) was sent and accepted first, the connector's own HTTP/2
  server refused the connection afterwards, and the redial started again
  from the shortest backoff.
- A request refused on a connection the edge is retiring fails with
  `http2: client conn not usable` when it has a body; a request without
  a body is retried on another connection, as before.

New metrics on the admin `/metrics`: `edge_conns_open`,
`edge_conn_refused_total{listener,reason}`,
`edge_response_write_timeouts_total`, `edge_http2_errors_total{type}`,
`edge_dns_rrl_dropped_total`, `edge_dns_rrl_slipped_total`,
`edge_dns_udp_shed_total` and `edge_dns_cookies_total{result}`. New
alarms: `conn_limited:<listener>` (a listener refusing connections for a
minute), `dns_rrl_active` (rate limiting for a minute) and
`admin_plaintext` ([docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) §6g and
§6h).

**Behind a load balancer or NAT.** The per-IP cap is on by default and
counts every open connection of a client across all zones: WebSockets,
SSE, long polls and idle HTTP/2 connections (up to 120s). The edge does
not read the PROXY protocol, so behind an L4 balancer or NAT that rewrites
source addresses (Kubernetes `externalTrafficPolicy: Cluster`, a load
balancer without client-IP preservation, a large corporate NAT) every
visitor seems to come from a few addresses: exempt those addresses with
`-conn-limit-exempt`, or set `-max-conns-per-ip 0`.

## Origins: client IP, TLS errors and private CAs

- **Client IP.** The edge sets `X-Real-IP` and `True-Client-IP` on every
  request to an origin to the visitor's socket address, the value of
  `X-Edge-Client-IP` (the header origins should trust), and drops the
  copies the visitor sent, including underscore spellings such as
  `X_Real_IP` that CGI-style servers read as the same header. There is no
  setting to pass the visitor's values through. `X-Forwarded-For` is
  unchanged: the inbound chain, then the socket address.
- **Origin TLS errors.** In `ssl_mode` full and strict, every failed TLS
  handshake with an origin is 502 with `X-Edge-Error: origin_tls_invalid`:
  a certificate that does not verify, a TLS alert (protocol version or
  group mismatch, a required client certificate), a reply that is not TLS
  (plain HTTP on the HTTPS port, `origin_unreachable` before), or the
  origin closing the connection during the handshake. A handshake timeout
  stays 504 `origin_timeout`, a refused or unreachable address 502
  `origin_unreachable`. TLS failures are not retried on another origin.
- **Size of response headers.** An origin's response may have at most 128
  KiB of headers. More is 502 `origin_unreachable`, logged as `origin
  request failed` with `server response headers exceeded 131072 bytes;
  aborted`, and counts as a fault of the origin. For origins behind a tunnel
  the limit is 1 MiB. Error texts in that log line are cut to 512 bytes.
- **Private origin CAs.** A pool can carry `origin_ca_pem`: a PEM bundle
  of 1 to 20 CA certificates, at most 64 KiB, `CERTIFICATE` blocks only
  and no PEM headers. In zones on `ssl_mode` strict, the pool's origins
  are verified against the bundle alone, in place of the edge's roots
  (the system pool, or `-origin-ca-file`); `full` never verifies and
  `flexible` uses HTTP. The pool's https health checks that verify (no
  `skip_verify`) use the bundle in every `ssl_mode`, so a bundle that does
  not cover the pool's origins marks them unhealthy. A bad bundle is 422
  `validation_failed` on `origin_ca_pem` (`invalid_origin_ca: ...`).

```sh
jq -n --rawfile ca origin-ca.pem \
  '{name:"private",origins:[{name:"o1",address:"192.0.2.10",port:443}],origin_ca_pem:$ca}' \
  | curl -s -H "Authorization: Bearer $TOKEN" -d @- $API/pools
```

Creating or updating a pool that has an `origin_ca_pem` (POST, PUT)
answers the warning `origin_ca_unused` while no enabled route of a zone
on strict uses the pool (a new pool always has it); `GET` of a pool and
the pool list do not carry it. Zone responses (`GET` and `PATCH
.../settings`) warn `origin_unverified` for a zone on `full`, and `GET
/api/v1/config/status` lists the published zones on `full` that route to
a non-tunnel origin.

**Upgrade every edge before giving any pool an `origin_ca_pem`.** An edge
built before this field refuses every config that carries a bundle
(`edgeconfig: digest mismatch`): it keeps serving its last good config,
for every tenant, and reports the refusal, which halts a staged rollout.
A bundle enters the published config as soon as an enabled route targets
its pool. The status line `edge_refuses_config` names such an edge.

## HSTS

A zone can send `Strict-Transport-Security` (RFC 6797), which tells
browsers to use only HTTPS for its hosts. The setting is `hsts` in the
zone's settings (off by default):

```sh
curl -s -H "Authorization: Bearer $TOKEN" -X PATCH $API/zones/$ZONE/settings \
  -d '{"always_use_https":true,"hsts":{"enabled":true,"max_age":300}}' | jq .warnings
```

| Field | Default | Meaning |
|-------|---------|---------|
| `enabled` | false | send the header; needs an `ssl_mode` other than `off` |
| `max_age` | 31536000 (one year) | seconds, 0 to 63072000 (two years), a browser keeps the policy after the last response that carried it; 0 tells it to forget |
| `include_subdomains` | false | the policy also covers every name below each host that sends it |
| `preload` | false | consent to the browsers' preload list; needs `include_subdomains` and a `max_age` of at least one year |

**Know the risk before you enable it.** A browser that has seen the
header refuses plain HTTP, and offers no way past a certificate error,
until `max_age` has passed; you cannot take that back for visitors who do
not return. Start with a small `max_age` (300), raise it once everything
works, and add `include_subdomains` only when every name of the zone
serves HTTPS. `preload` is close to permanent: removal from the list takes
months and never reaches browsers already shipped. With HSTS, an expired
certificate is an outage, not a warning page.

**A visitor's first visit is not protected.** HSTS works only in browsers
that have already received the header over HTTPS. The first visit over
plain HTTP, and any after `max_age` has passed, can still be intercepted
before the redirect, unless the domain is on the browsers' preload list.
Setting `preload` does not put it there: you submit the domain yourself.

The answers of `GET` and `PATCH` (and of a zone created with HSTS) carry
`warnings`:

| `kind` | Meaning |
|--------|---------|
| `hsts_not_published` | the setting is stored but not sent: the operator runs the control plane with `-zone-hsts=false` (below). It takes effect when the operator turns HSTS on. If the policy was sent before, that ends with the platform's next configuration, and browsers that received it keep it for its `max_age` |
| `hsts_without_always_use_https` | visitors on plain HTTP are not redirected, so they never see the header |
| `hsts_subdomains_not_https` | with `include_subdomains` and a `max_age` above 0: names of the zone that cannot serve HTTPS through the edge, with the reason (not proxied, delegated, no certificate, certificate expired); at most 5 are listed. Without `include_subdomains` nothing is checked, so set it with a small `max_age` first and read this warning |
| `hsts_preload` | the preload directive is set |
| `hsts_withdrawn` | only on the `PATCH` that disabled a published policy or dropped its `include_subdomains`: browsers keep the old one for up to its `max_age`. You do not get this warning while the operator runs with `-zone-hsts=false`, although it is true then too if the policy was sent before |

**To withdraw a policy**, set `max_age` to 0 in one request and keep it
enabled until the old `max_age` has passed; then disable it:

```sh
curl -s -H "Authorization: Bearer $TOKEN" -X PATCH $API/zones/$ZONE/settings \
  -d '{"hsts":{"enabled":true,"max_age":0}}'
```

Do not disable it first: a disabled policy sends nothing, so browsers
keep the old one.

For a zone with a policy the edge owns the header: it replaces the
origin's on every HTTPS response (cached, blocked and error responses
included) and removes it from plain-HTTP ones. Without a policy the
origin's header passes through unchanged, as before.

**For the operator: `platform control -zone-hsts`** is on by default: the
control plane sends the zones' HSTS settings to the edges. With
`-zone-hsts=false` zones can still store the setting, but no edge gets
it. `platform dev` always sends it.

**Decide before you first start a control plane that sends HSTS** on a
store that already holds HSTS settings (an upgrade, or a control plane
that ran with `-zone-hsts=false`). All stored settings go out together
with the next write to the store. The control plane makes writes itself,
for example when it renews or retries a certificate, so this can happen
within seconds of the start. Browsers then keep each policy for its
`max_age`, and no later change of yours takes it back from a visitor who
does not return.

1. List the zones that have it, while the old control plane still runs:

   ```sh
   curl -s -H "Authorization: Bearer $TOKEN" $API/zones \
     | jq -r '.items[] | select(.settings.hsts.enabled)
              | [.name, .settings.hsts.max_age, .settings.hsts.include_subdomains] | @tsv'
   ```

2. If a zone is not ready for it, start the new control plane with
   `-zone-hsts=false` from its first start on. Disable the setting in that
   zone, or fix the zone, and restart without the flag later.
3. Upgrade every edge that was built before HSTS support. Such an edge
   refuses **every** config that carries HSTS (`edgeconfig: digest
   mismatch`), for all tenants, and the rollout halts when it reaches it.

`GET /api/v1/config/status` shows the state in lines that start with
`zone hsts:`

| Line | What it means and what to do |
|------|------------------------------|
| `N zones enable HSTS but the published config (rev R) carries none: ...` | the settings are stored, but not sent yet. The next write sends them. If you do not want that, restart with `-zone-hsts=false` now |
| `the held revision N carries HSTS for Z zones, the stable revision S for none: ...` | the first revision with HSTS waits for your approval. The approval sends it to the edges. If you do not want that, do not approve it: restart with `-zone-hsts=false` |
| `the published config (rev R) carries HSTS for N zones although this control plane runs with -zone-hsts=false: ...` | you turned HSTS off, but no write has happened since. Make one, for example `PATCH /api/v1/zones/{zone_id}/settings` with `{}`, and approve its revision if the rollout holds it |
| `the stable revision N carries HSTS for Z zones: ...` | you turned HSTS off, but edges still get a revision that has it, until the rollout of a later revision without HSTS reaches them. Approve that revision if the rollout holds it. Wait until every edge has it before you downgrade an edge |
| `N connected edge(s) are too old for HSTS: ...` | these edges refuse, or will refuse, every config with HSTS. Upgrade them, or restart the control plane with `-zone-hsts=false` and make a write |

The control plane also logs one WARN at its start when zones enable HSTS
and the edges may not have it yet. It is one of these three:

- the first line of the table;
- `zone hsts: N zones enable HSTS and the edges may not have it yet: the
  rollout of rev R, which this start published, sends it to the edges,
  ...`. A start publishes by itself when, for example, the control plane
  was stopped in the middle of a rollout. The line comes at every start
  until the stable config has HSTS;
- `zone hsts: N zones enable HSTS. Without a usable rollout state file it
  is not known whether the edges have it already. ...`. If they have it,
  there is nothing to do. If not, the rollout that follows this start sends
  it.

If you do not want it sent, restart with `-zone-hsts=false` at once. The
WARN carries four counts: `zones_enabled`, `include_subdomains`, `preload`
and `zones_with_names_not_https`.

**To turn HSTS off for all zones**, restart the control plane with
`-zone-hsts=false`, make one write (the flag takes effect with the next
write, not with the restart), and approve the revision if the rollout
holds it. Browsers keep the policies they already have: to withdraw a
policy, use `max_age` 0 as above instead. While the flag is off, a zone
owner who disables HSTS is not told that browsers keep the policy; tell
them yourself. Before you then downgrade an edge to a build without HSTS
support, follow [Downgrading an edge](#downgrading-an-edge).

## Tunnels and connector keys

A tunnel publishes a private service without opening a port: `platform
connector` runs next to the service, dials out to the edges' tunnel
listeners and forwards what they send it. Pools use it as the origin
address `tunnel:<tunnel_id>`.

A connector authenticates with the tunnel's **secret** or with a **key
pair**. The secret is sent to every edge the connector attaches to, so
whoever reads it there or from its file can attach a connector. A key
never leaves the connector's host: for each connection the connector
signs a value that belongs to that TLS connection alone, and the platform
stores only the public key. Prefer keys for new tunnels.

```sh
# 1. The tunnel. Until a key is registered, no connector can attach.
TUNNEL=$(curl -s -H "Authorization: Bearer $TOKEN" \
  -d '{"name":"office","auth":"key"}' $API/tunnels | jq -r .tunnel_id)

# 2. On the connector's host: its key pair. Only connector-key.pub leaves it.
$PLATFORM keygen -purpose connector -out connector-key

# 3. Register the public key, and wait until every edge knows it: the
#    second command prints null once no live edge is pending. Right after
#    a control-plane start (warning connections_incomplete, 90s) or with
#    no live edge, null only means that it is not known yet.
jq -n --rawfile k connector-key.pub '{public_key_pem:$k}' \
  | curl -s -H "Authorization: Bearer $TOKEN" -d @- $API/tunnels/$TUNNEL/keys | jq .key.id
curl -s -H "Authorization: Bearer $TOKEN" $API/tunnels/$TUNNEL \
  | jq '.connections.pending_edges, [.warnings[]?.kind]'

# 4. Attach to at least two edges.
$PLATFORM connector -edge edge1.example.net:7844 -edge edge2.example.net:7844 \
  -tunnel-id "$TUNNEL" -key-file connector-key -origin http://127.0.0.1:3000
```

Edges listen for connectors on `-tunnel` (`:7844`, with `-tunnel-cert-file`
and `-tunnel-key-file`). The connector verifies that certificate against
the system's CAs, or those in `-ca-file`; `-server-name` overrides the name
it checks. Under `platform dev` the edge is `127.0.0.1:7844` with `-ca-file
.platform-dev/devca.pem -server-name localhost`.

Keys are Ed25519 or, with `keygen -alg mldsa65`, post-quantum ML-DSA-65. A
tunnel holds at most 8; give each connector its own, so that you can revoke
one alone. Never use a config
signing key as a connector key: the control plane refuses to register its
own, and an edge ignores a tunnel key it also trusts for configs. The
tunnel's `auth` says what connectors may use:

| `auth` | Connectors attach with |
|--------|------------------------|
| `secret` (default; omitted in answers) | the secret; registered keys are not used |
| `secret_or_key` | either: the mode to migrate in |
| `key` | a registered key only; the tunnel has no secret |

| Request | What it does |
|---------|--------------|
| `POST /api/v1/tunnels` | `name`, `description`, `auth`; answers `tunnel_secret` once (not for `key`) |
| `PATCH /api/v1/tunnels/{id}` | `{"auth":"..."}`; `key` needs a registered key and erases the secret; leaving `key` answers a new `tunnel_secret` |
| `GET /api/v1/tunnels/{id}` | the tunnel, with `connections` and `warnings` (the list has neither) |
| `POST /api/v1/tunnels/{id}/rotate_secret` | a new secret; the body's `grace` says how long the old one stays valid |
| `POST /api/v1/tunnels/{id}/end_secret_grace` | revokes the old secret now |
| `GET`, `POST /api/v1/tunnels/{id}/keys` | the registered keys; `{"public_key_pem":"..."}` registers one |
| `GET`, `DELETE /api/v1/tunnels/{id}/keys/{key_id}` | one key; deleting it detaches its connections |

Reads need a token that may read globally, changes one that may write
globally (operator, admin). No answer shows a secret again, nor a digest
of one.

**What the connections use.** `connections` on `GET /api/v1/tunnels/{id}`
sums what the live edges last reported (edges report every 15s; one that
falls silent still counts with its last report for up to 90s): `edges`
(edges with a connection), `secret`, `secret_previous` and `key`
(connections by credential), `pending_edges` (live edges that do not run
the tunnel's last change yet) and `unreported_edges` (older edges, which
do not say what their connections use). Zero members are left out. For 90s
after a control-plane start the warning `connections_incomplete` says that
some edges may be missing: wait until it is gone before you revoke
anything. A change is never refused because a connector still uses what it
revokes; it answers the warning `connections_cut` with the count instead.

### Moving a tunnel from its secret to keys

The steps never leave a connector without a credential its edge accepts.
Measured with real processes on 3 edges in the default rollout lane:
steps 2 to 5 took about 6 minutes for one connector, whose replacement was
started before the old process was stopped; of one request a second
through every edge, none failed. Step 7 is one more rollout (about 6
minutes).

1. Upgrade every edge, then the control plane, then the connectors.
2. Make a key on each connector's host (`platform keygen -purpose
   connector`) and register each `.pub` file.
3. `PATCH` the tunnel to `secret_or_key`.
4. **Wait until `GET /api/v1/tunnels/{id}` shows no `pending_edges`**
   (about 6 minutes in the default lane). An edge that does not have the
   change yet refuses a connector started with a key, even one that also
   has the secret.
5. Replace the connectors one at a time with `-key-file`. If the tunnel
   has only one, start the new process before you stop the old one;
   otherwise requests fail in between (502 `tunnel_unavailable`). Keep
   `-secret-file` next to it only while an edge of an older build is still
   in service: with both, a connector uses its key with every edge that
   supports keys and sends the secret only to an edge that does not. That
   also means that whoever holds an edge certificate can ask such a
   connector for the secret by posing as an old edge.
6. Wait until `secret`, `secret_previous`, `pending_edges` and
   `unreported_edges` are all gone and `edges` is the number of edges the
   connectors attach to.
7. `PATCH` the tunnel to `key`, then remove the secret files.

**Old edges.** An edge built before tunnel keys accepts these configs, but
knows only the current secret: it refuses keys, refuses every connector of
a tunnel on `key`, and refuses the old secret as soon as a rotation
reaches it, whatever the grace. A connector that has only a key logs WARN
`edge does not support key authentication (it is older than this
connector): ...` and sends such an edge nothing.

**A refused key.** The connector logs ERROR `edge refused the connector's
key: register it on the tunnel, and check that the tunnel's auth is
secret_or_key or key; ...` and retries with pauses up to 30s. It never
falls back to the secret: to use the secret again, restart it without
`-key-file`.

### Rotating a tunnel secret

`POST /api/v1/tunnels/{id}/rotate_secret` now keeps the old secret valid
for **24 hours** unless the request says otherwise, so connectors can be
moved one at a time:

1. Rotate. The answer holds the new `tunnel_secret`, once.
2. Wait until `pending_edges` is gone: until then an edge may still refuse
   the new secret. Then replace the connectors one at a time with it. If
   the tunnel has only one, start the new process before you stop the old
   one; otherwise requests fail in between.
3. When `secret_previous` is gone, end the grace
   (`.../end_secret_grace`), or let it run out.

**After a leak, revoke at once: `{"grace":"0s"}`.** Connectors on the old
secret are cut off as the change reaches each edge. `grace` is `0s` or `1s`
to `168h`. The grace counts from the request, not from when an edge hears
of it; the warning `grace_too_short` says when the rollout may not reach
every edge in time (then start connectors with the new secret beside the
running ones). An edge accepts the old secret until one minute past the
end by its own clock, and then detaches the connections on it at their
next ping (every 15s). Only one grace runs at a time: a second rotation
with a grace answers 409 `grace_active`; one with `0s` revokes both
secrets. If the answer with the new secret was lost, do not rotate again
with a grace: move the connectors to keys before the grace ends (the 409
message lists the steps).

### Watching tunnel credentials

Edge metrics: `edge_tunnel_auth_total{method}` and the gauge
`edge_tunnel_connections{auth}`, with `secret`, `secret_previous` and
`key`, and `edge_tunnel_auth_failures_total{reason}` with `malformed`,
`alpn`, `version`, `unknown_tunnel`, `bad_secret`, `previous_expired`,
`secret_not_allowed`, `key_not_allowed`, `unknown_key`, `bad_signature`,
`no_exporter`, `too_many` and `shutting_down`. The connector is told less:
a wrong credential and an unknown tunnel both answer `authentication
failed`. There is no new alarm. `/debug/config` on the admin listener shows
each tunnel's mode, its number of keys and the end of its grace. The
control plane logs `tunnel created`, `tunnel secret rotated`, `tunnel
secret grace ended`, `tunnel auth changed`, `tunnel key added` and `tunnel
key deleted` with the `request_id` of the audit entry.

What it does not do:

- A revocation (a deleted key, `0s`, `end_secret_grace`) travels like any
  change: about 6 minutes to the last edge in the default lane. There is
  no faster lane for it.
- An edge whose clock is behind accepts the old secret that much longer,
  until the next published config drops it. No alarm shows a clock skew.
- Deleting a key says how many connections use any key, not that one:
  edges do not report which key a connection used.
- The key authenticates the connector, not the traffic behind it; TLS to
  the edge still authenticates the edge with its certificate.

## Post-quantum key exchange

Every TLS link of the platform runs Go 1.27.5's defaults, which offer the
post-quantum hybrid key exchanges first (`X25519MLKEM768`, then
`SecP256r1MLKEM768` and `SecP384r1MLKEM1024`, then the classical groups).
A link therefore negotiates a hybrid whenever both ends support one and
the server side picks it: Go servers, every platform listener included,
always pick a hybrid the client offers, but a third-party origin,
health-check target or ACME CA may still choose a classical group
(counted, not alarmed). The platform measures what its TLS links
negotiate and, on the links whose both ends are its own, can require a
hybrid. Each flag below is `prefer` (default) or `require`; any other
value is a usage error (`must be "prefer" or "require"`):

| Flag | Link | With `require` |
|---|---|---|
| `platform edge -control-kex` | edge → control plane | needs an `https://` `-control` (usage error `-control-kex require needs an https:// -control` otherwise). A refused handshake raises `control_kex_refused`; the edge keeps serving its last-known-good config, and an edge that has an identity but no such config stays not ready (`no configuration loaded`). An edge that still has to enroll (a join token, no saved identity) has nothing to serve: if the self-test fails it exits 1 before any attempt (`enrollment failed`; nothing is sent, the admin listener never answers); if the control plane refuses the hybrid handshake it retries enrollment with backoff and its admin address shows why (`/readyz` 503 `... the last one: kex_refused`, alarms `control_kex_refused` and `enrollment_failed:kex_refused`; see [While the edge enrolls](#control-plane-and-edges-as-separate-processes)) |
| `platform edge -tunnel-kex` | connectors → the edge's tunnel listener | a classical connector fails the handshake (logged at info with `kex_require=true`) |
| `platform control -kex` | the API listener: edges and admin tools | needs `-tls-cert-file` and `-tls-key-file` (usage error otherwise) and a passing self-test. A client without a hybrid is refused at the handshake, `/healthz` included |
| `platform connector -kex` | connector → edges | TLS 1.3 with a hybrid group only; the self-test must pass |

`require` means TLS 1.3 and the three hybrid groups only. With
`-control-kex require` behind a proxy (`HTTPS_PROXY`), only the
handshake with the control plane, inside the CONNECT tunnel, must be
hybrid. The edge's own TLS handshake with an `https://` proxy keeps the
default settings (`prefer`), so a classical `https://` proxy now works
(before this revision it failed every control-plane request and raised
`control_kex_refused`). That proxy handshake is verified against the
same CAs as the control plane (`-control-ca-file` when set, otherwise the
system pool), is bounded by the transport's TLS handshake timeout, and
is not counted in `edge_tls_handshakes_total`. When it fails, the error
reads `tlskex: TLS handshake with the https:// proxy failed
(<host:port>): <cause>`: a transport failure (enrollment class `proxy`),
never `control_kex_refused`. A proxy that answers CONNECT with anything
but 200 now gives `assemble: the proxy refused CONNECT: <status>` (for
example `407 Proxy Authentication Required`; class `proxy`, never
`control_kex_refused`, even if its status text contains `tls: `), in
enrollment and in the edge's later polls, reports and token rotations
(before: net/http's bare status text, and under `require` a status text
containing `tls: ` raised `control_kex_refused`). `http://` and
SOCKS5 proxies have no TLS hop of their own, so `require` applies to
them as before. Turn `require` on for a
link once both of its ends run this revision, and check your admin tools
first: curl built with OpenSSL 3.0, for example, has no hybrid and gets
`curl: (35) ... sslv3 alert handshake failure` from a control plane on
`-kex require`.

**Self-test.** Each process runs two in-memory handshakes at start (about
3 ms the first time, about 1.2 ms after, measured on a shared 4-CPU
machine): one restricted to the hybrids and one with the defaults,
and both must negotiate a hybrid. When it fails, the edge raises
`pq_unavailable` and logs an error; the control plane logs an error; the
connector warns. With `require`, the control plane and the connector do
not start, and an edge on `-control-kex require` does not contact the
control plane at all (it raises `control_kex_refused` and keeps serving
its last-known-good config; an edge that still has to enroll exits 1).
One case still lets `require` run: `GODEBUG=tlsmlkem=0` removes the
hybrids from the defaults only, so `prefer` links go classical (and
alarm) while `require` links keep negotiating `X25519MLKEM768`. The
self-test tests the key exchange only: it uses the first test
certificate the process's `GODEBUG` and FIPS settings allow, ECDSA P-256,
then ML-DSA-65, then ECDSA P-384. Under `GODEBUG=tlsauth=no256ecc` or
`tlsauth=pq`, which forbid ECDSA P-256 certificates, it now uses an
ML-DSA-65 certificate and the self-test passes, so `require` no longer
refuses to start there (before this revision it failed,
`pq_unavailable` was raised and every `require` mode refused to start).
The links themselves still need certificates those settings allow:
`tlsauth=no256ecc` allows RSA, ECDSA P-384/P-521 or ML-DSA
certificates, `tlsauth=pq` only ML-DSA. The dev CA and ACME issue ECDSA
P-256, so with them every handshake fails on the certificate. The
self-test's first run then takes about 5 to 11 ms and 0.9 MiB (it
generates the ML-DSA key) instead of about 3 ms
and 0.54 MiB. A self-test that could not run because no test
certificate is allowed fails with `tlskex: the self-test certificate is
not allowed in this process (GODEBUG tlsauth, FIPS 140-3 mode): the key
exchange was not tested` and still raises `pq_unavailable` and stops the
`require` modes; with Go 1.27.5 no `tlsauth` value leads there.

**What to look at.**
- Edges: the counter `edge_tls_handshakes_total{path,group}` on the admin
  `/metrics`. `path` is `visitor`, `tunnel`, `origin`, `probe` or
  `control_client`; `group` is a hybrid (`X25519MLKEM768`,
  `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`), a classical group (`X25519`,
  `P256`, `P384`, `P521`, `tls12`), `other` (a TLS 1.3 group outside this
  list, such as the standalone post-quantum `MLKEM1024`, which Go does not
  enable by default; counted as not hybrid, so it raises the classical
  alarms), `plaintext` (an `http://` origin, probe or control plane) or
  `unknown`. Every path counts only handshakes that completed, once per
  connection: the client paths (`origin`, `probe`, `control_client`,
  `acme`) no longer count a handshake that failed after the server's
  certificate chain was accepted (a bad signature or Finished), and
  through an `https://` proxy (`HTTPS_PROXY`, for `control_client` and
  `acme`) only the handshake with the target inside the CONNECT tunnel
  counts, never the proxy's own, nor a refused CONNECT. A client-side TLS
  1.2 handshake now carries its ECDHE group (still labelled `tls12`).
  And these alarms:

  | Alarm | Raised when |
  |---|---|
  | `pq_unavailable` | the start-up self-test failed |
  | `control_link_classical` | the most recent handshake with the control plane was classical (a TLS-terminating proxy in front of it, for example) |
  | `control_link_plaintext` | `-control` is `http://` to a host that is not loopback |
  | `control_kex_refused` | with `-control-kex require`: the most recent control-plane request failed in the handshake, or was not sent because the self-test failed. Never for the handshake with an `https://` proxy or a refused CONNECT |
  | `enrollment_failed:<class>` (new) | only while the edge enrolls: the class of the last failed enrollment attempt (see [While the edge enrolls](#control-plane-and-edges-as-separate-processes)) |
  | `tunnel_kex_classical:<tunnel_id>` | that tunnel's most recent connector connection was classical (at most 16 tunnels; more are counted in `edge_tunnel_kex_classical_untracked_total`) |

- The control plane: `GET /api/v1/tls` (any global reader), for its API
  listener (`control_server`) and its ACME client (`acme`). A control
  plane with TLS, after two requests from curl with OpenSSL 3.0:

  ```json
  {"self_test":{"ran":true,"ok":true,"at":"2026-12-15T05:21:23.081278015Z"},
   "paths":{"control_server":{"counts":{"X25519":2},"total":2,"hybrid":0,
     "last":{"version":772,"group":29,"label":"X25519"},"last_at":"2026-12-15T05:21:23.097408459Z"}}}
  ```

  `version` 772 is TLS 1.3; `group` is the IANA number (4588 for
  `X25519MLKEM768`). A listener without TLS records nothing (`"paths":{}`).
- Connectors log each tunnel handshake as `tunnel key exchange` with
  `edge`, `group` and `hybrid`: at info when hybrid, at warn when
  classical.

**What it does not do.** `require` keeps that link's session keys safe
from traffic recorded now and decrypted later; it does not make
authentication post-quantum. The certificates the platform issues (dev
CA, ACME) are ECDSA P-256 and operator certificates are whatever their
files hold (typically ECDSA, RSA or Ed25519; ML-DSA certificates on the
platform's listeners are untested, the self-test's in-memory one aside):
none of these is quantum-safe.
Config signatures can now carry ML-DSA-65 next to Ed25519 (below), but
that protects the configs, not any TLS link. Visitors, origins, health checks and the ACME CA are
measured but never forced: a hybrid-only rule there would refuse every
client or server without one. The edge's admin listener, DNS and the
connector's connections to its local origin are not measured. The
self-test checks this process, not its peers. See
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) §6i.

## Config signatures and trust

The control plane signs every config with each `-signing-key-file` key
(repeatable, at most 8); an edge given `-trusted-key-file` keys checks
the signatures before it loads a config, and before it decodes one that
comes from its control URL (see [Answers that an edge does not
trust](#answers-that-an-edge-does-not-trust)). Two algorithms are supported:
`ed25519` (Ed25519, the default) and `mldsa65` (ML-DSA-65, FIPS 204, a
post-quantum signature from Go's standard library). `platform keygen
-out FILE` writes an Ed25519 key, `platform keygen -alg mldsa65 -out
FILE` an ML-DSA-65 key (any other `-alg` is a usage error, `-alg "x":
want one of ed25519, mldsa65`, exit 2). Both write the private key to
FILE (mode 0600) and the public key, the trust file for the edges, to
FILE.pub (mode 0644), and neither file is ever overwritten (`keygen:
FILE exists; refusing to overwrite a key`, exit 1):

```
$ platform keygen -out ed.key
public key: sXwMZxXGq7RgDki0PYPQQ5XEmFmT/om/V9vNgQHkwYY=
key id:     6f81b7b62d86cce2 (ed25519)
control:    -signing-key-file /path/ed.key
edges:      -trusted-key-file /path/ed.key.pub
$ platform keygen -alg mldsa65 -out ml.key
public key: sha256:5e7986dbcc0779b3e4058d0c1a0b595c8a6625a2537d986a5d3eb6c2d42bca08 (ML-DSA-65; the key is in the .pub file)
key id:     6a50080b2b038f55 (mldsa65)
control:    -signing-key-file /path/ml.key
edges:      -trusted-key-file /path/ml.key.pub
order:      1. control signs with it (keep the ed25519 key); 2. edges trust it; 3. edges -require-sig-alg mldsa65 once every edge reports sig_alg_requirable:mldsa65
```

The paths printed are absolute. An ML-DSA-65 public key is 1952 bytes,
so keygen prints the SHA-256 of the raw 1952-byte key instead (not of
the file; to check a `.pub` file:
`grep -v -- ----- ml.key.pub | base64 -d | tail -c 1952 | sha256sum`).
The key ID, which `check-config` and
the control plane's start line print, identifies the key as well: it is
the first 16 hex characters of SHA-256(`mldsa65` ‖ 0x00 ‖ public key).
The private key file is PKCS#8
PEM (`PRIVATE KEY`) in the seed-only form (the 32-byte seed), the only
ML-DSA private key form this build reads, and `FILE.pub` is PKIX PEM
(`PUBLIC KEY`). Keys made elsewhere:
- OpenSSL's default ML-DSA output (seed and expanded key, the "both"
  form) is refused at start with an error that ends `use e.g. "openssl
  pkey -provparam ml-dsa.output_formats=seed-only" to convert to a
  seed-only key`: convert it with that command.
- A key holding only the expanded form, without its seed (for example
  OpenSSL with `ml-dsa.output_formats=priv-only`), is refused at start
  and cannot be converted: the error ends `the key holds only the
  expanded form, without the seed, so it cannot be converted to the
  seed-only form: make a new key with platform keygen -alg mldsa65`. A
  new key has a new public key, so the edges must trust its `.pub`
  (steps 2 and 3 below).
- ML-DSA-44 and ML-DSA-87 keys are refused everywhere at start:
  `-signing-key-file F: unsupported signing key algorithm ML-DSA-44
  (ML-DSA signing keys must be ML-DSA-65: platform keygen -alg mldsa65)`
  on the control plane, and `-trusted-key-file F: unsupported trusted key
  algorithm ML-DSA-44 (ML-DSA trust files must hold an ML-DSA-65 key:
  platform keygen -alg mldsa65)` on edges and in `check-config` (or
  `ML-DSA-87`).
- The same key given twice to the control plane is refused:
  `-signing-key-file F: the same key as G (<alg> key <id>)`; more than 8
  files: `-signing-key-file: at most 8 keys`.

The control plane signs every config with every key, ed25519 keys first,
then ML-DSA-65, and checks each signed config as an edge trusting all its
keys and requiring all their algorithms would before it publishes it.
Its start line now names each key's algorithm: `msg="control plane
serving" ... signing_keys=6f81b7b62d86cce2(ed25519),6a50080b2b038f55(mldsa65)`
(it printed bare IDs before; update log parsers). `GET
/api/v1/config/rollout` `signing_keys` lists the bare IDs in signing
order, and `signing_key_algs` the algorithm of each in the same order
(both `[]` when configs are not signed). ML-DSA signing is randomized
(FIPS 204's hedged mode): the same revision signed twice (after a
control-plane restart, for example) gets different ML-DSA signature
bytes, the same digest and the same verdicts.

**Sizes and costs.** An ML-DSA-65 signature is 3309 bytes (4412 base64
characters in the config's JSON, against 88 for Ed25519), so a
dual-signed config is about 4.4 KiB larger: 915 to 5382 bytes for a
small sample config, 2190 to 6699 bytes for a replay last-known-good
file. The control plane's `-max-config-bytes` (default 256 MiB) counts
the signatures. Measured with `go test -bench` in `internal/edgeconfig`
on a shared 4-CPU 2.3 GHz Xeon: signing 565 µs with ML-DSA-65 against
22.4 µs with Ed25519; an edge's verification 206 µs with both algorithms
required, 161 µs for ML-DSA-65 alone, 46.3 µs for Ed25519 alone. An
ML-DSA-65 private key holds about 96 KiB of the control plane's heap, a
parsed public key about 3 KiB of an edge's.

**Trusting a key and requiring its algorithm are separate.** The
`-trusted-key-file` keys (repeatable) are the keys an edge trusts;
`-require-sig-alg` (repeatable) names the algorithms every config must
carry a valid signature of. With trusted keys and no `-require-sig-alg`,
`ed25519` is required. Named algorithms are added to `ed25519`, which
stays required for as long as an ed25519 key is trusted (naming it too is
harmless). The rule:

- a config is accepted when its digest matches and, for **every required
  algorithm**, it carries a valid signature by a trusted key of that
  algorithm; within one algorithm any trusted key will do, which is how a
  key is rotated without downtime;
- a signature by a trusted key of a required algorithm must be valid: an
  invalid one, or one that names another algorithm, rejects the config
  even when another trusted key signed it validly. A config with more
  than 8 signatures is rejected too;
- a signature of an algorithm that is trusted but not required is checked
  and reported (the alarms and metrics below), never enforced, so
  trusting a key of a new algorithm never makes an edge reject a config.
  A key of a required algorithm (ed25519 today) is enforced as soon as it
  is trusted (previous item), and trusting an ed25519 key again after
  retiring ed25519 makes ed25519 required again. An invalid signature of
  an algorithm that is not required is ignored and counted
  (`edge_config_sig_unverified_total{reason="invalid"}`, once per
  installed config, the last-known-good config reloaded at start
  included); a WARN is logged when the algorithm's verdict changes, not
  for every config (before this revision, an invalid one rejected the
  config);
- once an algorithm is required, a config without its valid signature is
  rejected, even when it carries every other valid signature;
- signatures by keys the edge does not trust are ignored, so a config
  signed only by such keys is rejected.

An ed25519-only edge decides exactly as before. Trust settings are read at
start only. `-require-sig-alg` accepts `ed25519` and `mldsa65`. At start
an edge logs the policy, for example `msg="config signature policy"
required="[ed25519 mldsa65]"`. A trusted key file that is neither an
Ed25519 nor an ML-DSA-65 public key stops the edge at start (for example
`unsupported trusted key algorithm RSA`, `no PEM block found`, or `this
is a private key; give edges the public key (the .pub file keygen
wrote)`); signing keys are checked the same way (`unsupported signing
key algorithm X (configs are signed with ed25519 or ML-DSA-65 keys; use
platform keygen)`). A `-require-sig-alg` the
trusted keys cannot meet stops the edge at start too (exit 1; the error is
logged as an ERROR line, `level=ERROR msg="..."`, whose `msg` is the text
below; `platform check-config` prefixes `check-config: `), for example:

```
-require-sig-alg: edgeconfig: required algorithm "rsa": unsupported signature algorithm (every required algorithm needs a -trusted-key-file of it; without -require-sig-alg, ed25519 is required when keys are trusted, and it stays required while a key of it is trusted)
```

The same parenthesis follows `edgeconfig: algorithm <alg> is required,
but no key is trusted` (`-require-sig-alg <alg>` without any
`-trusted-key-file`, whatever `<alg>` is: this is checked before whether
the algorithm is supported) and `edgeconfig: algorithm <alg> is required, but no
<alg> key is trusted (trusted: ...)` (a named algorithm whose last key
file was removed). The control plane checks every config it signs as an edge
trusting its signing keys would, and does not publish one that fails
(`last_error` in `GET /api/v1/config/status`).

Alarms (on the edge's `/status` and in `GET /api/v1/config/status`
`edges[].alarms`):
- `unsigned_config`: `platform edge -control` runs without
  `-trusted-key-file`, so the edge loads configs without checking any
  signature, and a small answer can make it use gigabytes of memory.
  Unsigned configs are still accepted in this revision. The
  control plane's status warning `configs are published unsigned: edges
  cannot verify them (unsigned_config)` now shows whenever it has no
  signing keys, before any edge is known too.
- `lkg_untrusted`: the last-known-good config saved on disk fails the
  trust policy at start (it is unsigned, a required algorithm has no
  valid signature, a key of a required algorithm has an invalid or
  mismatched signature, it carries more than 8 signatures, or its digest
  is empty). Trusting a key of an algorithm that is not required never
  raises it. The edge does not serve it and
  stays not ready until a verified config arrives; the WARN line names
  the file, the error and, for a missing signature, a `hint`: restart
  with the previous `-trusted-key-file` and `-require-sig-alg`, or have
  the control plane sign with every required algorithm's key first.
- `lkg_corrupt`: the last-known-good file exists but cannot be read
  back intact: its content does not match its digest, it is truncated or
  not a config, it holds a schema newer than this build, or it cannot be
  read (permissions). It is not served, so until the source delivers a
  config the edge serves nothing. The remedy is the disk or whoever wrote
  the file, not the trust settings. If you copy the file, copy it
  unchanged: a program that writes it again loses what it does not know,
  and the digest no longer matches. An edge older than this version also
  raises it, with `digest mismatch`, when it was downgraded and the file
  holds a setting it does not know: the file is good, the edge is too old
  for it (see [Downgrading an edge](#downgrading-an-edge)). Logged at
  ERROR `ignoring an unreadable last-known-good config; it is not served,
  and until the source delivers a config the edge serves nothing (alarm
  lkg_corrupt)`
  with `path`, `err` and `cause`; cleared when a new last-known-good file
  is written.
- `sig_alg_unsigned:<alg>` (for example `sig_alg_unsigned:mldsa65`): `<alg>` is trusted but not required, and
  the live config or the config the last-known-good file holds has no
  valid signature of it: do not require it yet. Expected between trusting
  the algorithm and dual-signing.
- `sig_alg_requirable:<alg>` (for example `sig_alg_requirable:mldsa65`): `<alg>` is trusted but not required,
  and both the live config and the config the last-known-good file holds
  (read at start or last written; the live one alone without a state
  directory or before the file holds one) carry a valid signature of it:
  it can be required now. A dual-signed config whose last-known-good
  write failed (`lkg_write_failed`) does not count once the file holds a
  config from this run (loaded at start or written since): the alarm then
  stays `sig_alg_unsigned:<alg>` until a write succeeds. Before that, the
  live config alone decides, so never act on the alarm while
  `lkg_write_failed` is raised.

While an ed25519 key is trusted, `ed25519` is always required, so no
`sig_alg_*:ed25519` alarm appears. Edge metrics:
`edge_config_sig_unverified_total{alg,reason}` (configs accepted without a
valid signature of a trusted algorithm that is not required, for example
`alg="mldsa65"`; `reason` `unsigned` or `invalid`), and the gauges `edge_sig_algs_unsigned` and
`edge_sig_algs_requirable` (the number of each alarm). At start an edge
with trusted keys logs INFO `config signature policy` with `required`,
`trusted` and `trusted_not_required`.

**Rotating a key of one algorithm** (ed25519 or mldsa65) is make-before-break:
restart the control plane signing with the old and the new key; add the
new public key to the edges (trusting it early is harmless while the
config carries no bad signature under its key ID); once
`keys_since` in `GET /api/v1/config/rollout` is set and the stable
revision and every edge's applied revision are at least `keys_since`,
remove the old public key from the edges (preflight below: a saved config
signed by the old key alone would be refused); then restart the control
plane with the new key only.

**Moving a fleet from Ed25519 to Ed25519 + ML-DSA-65.** The order is
dual-sign, trust, require; no edge rejects a good config at any step if
it is followed. Rehearsed by replay R8d, the e2e test
`TestDualSignedConfigsEndToEnd` and `TestControlAndEdgeDualSign`:

0. Upgrade every edge and then the control plane to a version that
   supports ML-DSA-65, and make the key: `platform keygen -alg mldsa65
   -out ml.key` on the control plane's host; copy `ml.key.pub` to the
   edges.
1. **Dual-sign.** Restart the control plane with both keys, keeping the
   ed25519 one: `-signing-key-file ed.key -signing-key-file ml.key`. Do it
   while `GET /api/v1/config/rollout` shows the rollout complete: the
   saved rollout state file is signed with ed25519 only, so this restart
   does not use it (ERROR `rollout: saved state unusable; learning the
   stable revision from the edges`, `restored` `"edges"`, and
   `persist_error` names `mldsa65` until the first dual-signed write), and
   the stable revision comes from the edges' reports. Without a usable
   state file the restart takes a new revision, which carries both
   signatures, and rolls it out in stages. It waits for your approval
   first if the edges run other content than this start compiles; time
   alone can cause that (see [the upgrade
   notes](#for-tunnel-keys-secret-rotation-and-hsts)).
   Every later config carries both signatures as well (`keys_since` in
   `GET /api/v1/config/rollout` is the first revision signed with every
   key). Wait for that rollout to complete
   before you restart the control plane again (a restart in between needs
   an approval): an edge keeps its ed25519-only copy until its stage, and
   saves the new one as its last-known-good config once it has run a
   minute without faults.
   Edges that trust ed25519 alone, of
   this build and of earlier ones, accept dual-signed configs and ignore
   the ML-DSA-65 signature (checked with real binaries of commits
   `d99b723` and `2861613`, one of them with `-require-sig-alg ed25519`:
   they served the dual-signed configs, wrote a dual-signed `lkg.json`
   that their own `check-config` accepted, and restarted from it with the
   control plane stopped; a manual run, not part of CI).
2. **Trust.** Restart the edges one at a time with
   `-trusted-key-file ed.key.pub -trusted-key-file ml.key.pub`, without
   `-require-sig-alg mldsa65`. Nothing is rejected at this step. An edge
   reports `sig_alg_requirable:mldsa65` once both its live and its
   last-known-good configs carry a valid ML-DSA-65 signature, and
   `sig_alg_unsigned:mldsa65` before that (trusting before dual-signing
   only shows `sig_alg_unsigned:mldsa65`; it never rejects). Do not trust
   `ml.key.pub` on edges built before ML-DSA-65: they refuse to start
   (`-trusted-key-file ml.key.pub: unsupported trusted key algorithm
   ML-DSA-65`, exit 1).
3. **Check.** Wait until every edge reports `sig_alg_requirable:mldsa65`
   (`edge_sig_algs_requirable` 1, `edge_sig_algs_unsigned` 0; not while
   `lkg_write_failed` is raised), then on each edge, as its user:

   ```sh
   platform check-config -config-file <state-dir>/lkg.json \
     -trusted-key-file ed.key.pub -trusted-key-file ml.key.pub -require-sig-alg mldsa65
   ```

   Go on only when it exits 0 with `"signature_policy": "accepted"` and
   `mldsa65` `"verified": true` in `algorithms`. On an ed25519-only file
   it exits 1 with `"error": "edgeconfig: no signature from a trusted key
   for mldsa65 (a config must carry a valid signature for every required
   algorithm: ed25519, mldsa65)"` and `"missing_algorithms":
   ["mldsa65"]`; checked without `-require-sig-alg mldsa65`, the same
   file reads `accepted` with `"accepted_if_required": false` for
   `mldsa65`.
4. **Require.** Restart the edges one at a time with
   `-require-sig-alg mldsa65` (ed25519 stays required on its own while
   `ed.key.pub` is trusted). The start log reads `msg="config signature
   policy" required="[ed25519 mldsa65]"`. From now on a config without a
   valid ML-DSA-65 signature is refused even when its Ed25519 signature
   is valid: no signature gives `edgeconfig: no signature from a trusted
   key for mldsa65 (a config must carry a valid signature for every
   required algorithm: ed25519, mldsa65)`, a forged or damaged one
   `edgeconfig: invalid signature by trusted key <id> ...`.

What goes wrong out of order, as R8d replays it:
- **Require before dual-sign** (step 4 before step 1): `check-config`
  exits 1 (step 3), and an edge restarted that way anyway refuses its
  own last-known-good config (`lkg_untrusted`) and every config of the
  control plane, and serves nothing until dual-signed configs arrive or
  it is restarted with its former flags. Only that edge is affected; when
  the config it refuses is the completed stable revision, the rollout
  stays complete.
- **The control plane loses its ML-DSA key after step 4** (restarted
  without `-signing-key-file ml.key`): the canary refuses the next
  revision and the rollout halts before any other edge is targeted
  (`halt` `rejected by <edge-id>: edgeconfig: no signature from a trusted
  key for mldsa65 ...`). Restore the key, make or wait for the next
  change, then approve each held candidate (`POST
  /api/v1/config/rollout/approve` with `{"rev": <candidate>}` from `GET
  /api/v1/config/rollout`) until the rollout is complete; after a halt
  every later revision is held, and R8d needed 2 approvals.
- A later control-plane restart that drops the ML-DSA key restores the
  rollout state from the dual-signed file (`restored` `"file"`), so the
  edges' reports are not needed then.

For `platform dev`, `-mldsa` (off by default) creates
`.platform-dev/signing-key-mldsa65` (mode 0600) and `.pub` (0644) at the
first start, dual-signs, and makes the dev edge trust and require both
algorithms; without it nothing changes. Started with `-mldsa` over a
state directory whose last-known-good config is ed25519-only, the dev
edge briefly shows `lkg_untrusted` until the in-process control plane
delivers a dual-signed config.

**Adding another algorithm later, or retiring ed25519.** The same
order applies to any registered algorithm. When adding a third one,
keep the `-require-sig-alg` flags already given: only `ed25519` is kept
without being named. To retire `ed25519`, the edges stop trusting it
(remove its key files, keep `-require-sig-alg mldsa65`) **before** the
control plane stops signing with it. No test or replay rehearses
retiring `ed25519`.

**Requiring too early** (or removing the key the control plane signs
with): the restarted edge refuses its last-known-good config
(`lkg_untrusted`), rejects every config of its source (`rejected` and
`error` of that edge in `GET /api/v1/config/status`, the error naming the
missing algorithm), and serves nothing (`/readyz` 503, DNS REFUSED) until
the control plane signs with it or the edge is restarted with its
previous settings. If a candidate is rolling at that moment, its
rejection halts the rollout (the next revision is then held for
approval); a rejection of the completed stable revision does not affect
the rollout. **Before restarting an edge with new trust settings, check
its saved config with them**, on that edge and as its user (the file is
mode 0600):

```sh
$PLATFORM check-config -config-file <state-dir>/lkg.json \
  -trusted-key-file new-1.pub -trusted-key-file new-2.pub -require-sig-alg <alg>
```

Restart only if the report says `"signature_policy": "accepted"` (exit
0). `signature_policy` follows the required algorithms (`not_checked`
without `-trusted-key-file`); `required_algorithms` lists them (ed25519
included whenever an ed25519 key file is given); `algorithms` has one
entry per trusted algorithm (`alg`, `required`, `signed`, `verified`, and
for one that is not required `accepted_if_required`: whether an edge that
also required it would accept the file); `missing_algorithms` lists the
trusted algorithms without a valid signature, required or not. With a key
the config is not signed by, it reads (abridged: the report also has
`epoch`, `rev`, `digest`, `schema`, `signature_key_ids`, `verified` and
`sections`):

```json
{"ok": false, "error": "edgeconfig: no signature from a trusted key (ed25519)",
 "signatures": [{"key_id": "16fc99c6220d3f16", "alg": "ed25519", "trusted": false, "valid": false}],
 "trusted_algorithms": ["ed25519"], "required_algorithms": ["ed25519"],
 "signature_policy": "rejected", "missing_algorithms": ["ed25519"],
 "algorithms": [{"alg": "ed25519", "required": true, "signed": false, "verified": false}]}
```

(exit 1).

**What ML-DSA-65 protects, and what it does not.** Once every edge
requires `mldsa65` (step 4), a config is accepted only with a valid
ML-DSA-65 signature by a trusted key in addition to its valid Ed25519
signature (both algorithms are required). So the authenticity of configs no longer rests on Ed25519 alone: a
future attacker with a quantum computer who could forge Ed25519
signatures could not make edges load a config without also forging
ML-DSA-65 or stealing its private key. It does not protect:
- anything before step 4: until `mldsa65` is required its signature
  protects nothing; a config stripped of it, or carrying an invalid one,
  is accepted (only counted and alarmed), and edges that trust ed25519
  alone never check it;
- TLS: the links' authentication (certificates, ECDSA P-256 from the dev
  CA and ACME) stays classical, and their confidentiality depends on the
  key exchange (see
  [Post-quantum key exchange](#post-quantum-key-exchange)), not on
  config signatures;
- the secrets inside a config (certificates' private keys, the zones'
  challenge-cookie keys, which are replaced by
  [rotating the platform secret](#rotating-the-platform-secret)): a
  signature proves who made a config, it does not hide what it holds;
  whoever can read a config (over a plain `http://` control link, or in an
  edge's `lkg.json`) reads them;
- a stolen signing key: whoever holds a trusted private key of every
  required algorithm (the control plane's two key files) can sign any
  config;
- an edge without `-trusted-key-file`, which accepts unsigned configs
  (`unsigned_config` only warns).

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) §6j and D31, D35, D42.

### Answers that an edge does not trust

An edge with `-trusted-key-file` checks what its control URL answers while
it arrives, and decodes it only if the digest matches and the signatures
satisfy the rule above. Until then an answer costs at most a few times the
memory of the bytes that were sent. 12 KB that nobody signed can take 3 GB
when they are decoded; the edge refuses them and stays at about 30 MB.

**When an edge refuses a config**, it goes on with the one it has and:

- reports the refusal to the control plane at once (`rejected` and `error`
  of that edge, and the line `edge_refuses_config`, in `GET
  /api/v1/config/status`), logs ERROR `config rejected; keeping the current
  config` and counts it in `edge_rejects_total`. Once the edge has taken a
  later config, the line goes away; `rejected` and `error` can stay;
- waits, and asks for the config again. The first pause is at most 1
  second, each further one can be twice as long as the one before, at most
  30 seconds. At that length an edge asks about every 16 seconds on average,
  downloads the whole config each time, and logs and counts each refusal. So
  alert on `edge_rejects_total` going up, not on its value.

You need not restart the edge once the cause is gone. When the control plane
offers it a config that is signed as it requires, the edge takes that one
after its current pause, even if the config has the revision number of the
refused one.

**When a refusal halts a rollout.** An edge can report only which revision
the refused config claimed to be. So a refusal counts only if the control
plane has sent the edge this revision, or a later one, since it started:

- if it has, and the revision is the one being rolled out, the rollout halts
  at once, with `rejected by <edge>: <reason>`;
- if it has not, the refusal alone halts nothing. The line
  `edge_refuses_config` then says that the config `claimed to be` that
  revision. Something else may answer the edge in place of the control
  plane, or the control plane sent the revision before its last restart;
- a refused config that names no revision halts a rollout that has reached
  this edge, with `unnamed rejection by <edge> ...`.

An edge that does not take its revision stops the rollout in the second case
too, but later: with `apply timeout <edge>`, 2 minutes after the rollout has
reached that edge. After a restart of the control plane a rollout starts
again at its first stage, so for the last edges that takes more than 8
minutes. A revision that an edge has run and found faulty halts the rollout
in every case.

The reason is in `error` and in the log line (`err`). `configsync: poll: `
stands before all but those of the first row:

| Reason | Meaning |
|--------|---------|
| `edgeconfig: no signature from a trusted key ...`, `edgeconfig: invalid signature by trusted key <id>` | the config is whole, but not signed as the edge requires: another signing key, a missing algorithm, or somebody else's config |
| `edgeconfig: digest mismatch (have ..., computed ...)` | the content is not what was signed: something changed or rewrote it on the way |
| `edgeconfig: unsupported schema N ...` | the config needs a newer edge |
| `edgeconfig: decode: not in the form a control plane writes: ...` | it is not a config, or a program between the control plane and the edge rewrote it (white space or another order of the members is enough, even if the content is the same) |
| `edgeconfig: decode: cut short, or followed by something else`; for a compressed answer also `edgeconfig: decode: unexpected EOF`, `edgeconfig: decode: gzip: ...` and `gunzip: ...` | the end is missing, something was added, or the compressed bytes are damaged |
| `edgeconfig: decode: the answer is larger than the limit of 268435456 bytes` | more than 256 MiB as sent, see below |

If the config claims to be the revision that the edge runs, or one it went
back from because of faults, the edge needs nothing from it. It then logs
WARN `config refused; the edge needs none for this revision` and reports no
refusal. The same holds for the edge's last good revision, if only the
signatures are wrong and the content is the one the edge has: the edge then
goes back to its own copy.

An answer that the connection cut off, or that has the revision the edge
already has, is no refusal: the edge logs WARN `config source unavailable;
serving the current config`. It waits after such an answer in the same way.
But an answer can be cut so that the edge cannot see it, for example by a
proxy that sends no length and closes the connection early. That is a
refusal like any other (`unexpected EOF`), and can halt a rollout. The
control plane itself always sends the length.

**Size.** An edge with trusted keys takes at most 256 MiB for one answer, as
sent. A control plane sends configs compressed, and `-max-config-bytes`
counts them before compression, so with its default (256 MiB) every config
fits. If you raise it, look at the certificates: they compress badly. A
config with 55,000 zones and an ML-DSA-65 certificate for each has 424 MiB
and is 292 MiB compressed, and every such edge refuses it. The control plane
does not warn. A proxy that removes the compression has the same effect on a
config above 256 MiB.

**What a host that answers in place of the control plane can still do**, to
an edge with trusted keys:

- keep new configs from it, or hand it an older one that the control plane
  signed. The alarm `stale` shows the first only while the host sends no
  empty answers: those say that there is nothing new;
- halt a rollout that has reached this edge: by the apply timeout if it
  keeps the revision from the edge, or at once with an answer that names no
  revision, or that claims to be the revision after the control plane has
  sent it. The next revision then waits for your approval. Before the
  rollout has reached the edge, such answers halt nothing;
- make the control plane skip revision numbers, once for each edge until the
  control plane starts again. An approval can then get 409 (`edges run
  another revision with the number ...`): approve the revision that `GET
  /api/v1/config/rollout` shows after that;
- use its CPU: the check of one answer can keep one CPU busy for up to 45
  seconds, and with the pauses about 70 % of one CPU over time (an
  estimate). On an edge with a single CPU the median DNS answer then took
  about 20 ms instead of less than 1 ms, and no query failed;
- use memory for a moment: up to about 650 MiB if it sends 256 MiB;
- send false health data about other edges, which is not signed. The edge
  leaves out at most half of a name's addresses because of it.

**Not protected**: an edge without `-trusted-key-file`; and config files
(`platform edge -config-file`, `platform check-config`), which are decoded
first. A small compressed file can take gigabytes there, so use only files
from places you trust.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) §6e, §6g and
§6j, and D61.

## Rotating the platform secret

The control plane derives each zone's challenge key, which edges use to
issue and check challenge clearance cookies, from one secret in its store.
Whoever has it can forge clearances for every zone. Rotate it after a
suspected leak of the store file, a backup or an edge's `lkg.json`, and
from time to time. Nobody handles the secret: it is never shown.

```sh
curl -s -H "Authorization: Bearer $TOKEN" -X POST $API/platform_secret/rotation | jq .
curl -s -H "Authorization: Bearer $TOKEN" $API/platform_secret/rotation | jq .rotation
```

`POST` (admin only) answers 202 at once and the rotation goes on by
itself, across control-plane restarts too:

| Phase | What edges do | What visitors see |
|-------|---------------|-------------------|
| `accept` | sign with the current key, and also accept the next one | nothing |
| `sign` | sign with the new key, and still accept the previous one | nothing: clearances from before stay valid |
| then the previous key retires | accept the new key only | nothing: every clearance issued with the old key has expired |

A phase ends once its revision is published, stable in the rollout and
running on every live edge, and has stayed so for 90s (an edge's watchdog
may still revert it before). In phase `sign` the previous key is accepted
until 37 minutes after the phase's revision was in place on every live
edge (`settled_at`): the 30 minutes a clearance lives, 5 for a challenge
and 2 for clocks. **Expect about 51 minutes in the default rollout lane**
until the previous key retires: two rollouts of about 6 minutes, the 90s
of `accept` and the 37 minutes. The retirement is a revision too, so the
last edge stops accepting the previous key about 6 minutes later, after
about 57 minutes in all.

`GET` (any token that may read globally) shows `phase`, `phase_since`,
`phase_rev`, `next_phase`, `next_phase_due` (when only time is missing),
`settled_at`, `waiting_for` in words, `stalled`, and next to it
`last_rotation`, `last_completed_rotation`, `previous_key_accepted_by`
(the live edges that still accept the key the last rotation retired) and
`secret_since`. Three warnings appear on `GET /api/v1/config/status`:

- `platform_secret_rotation_stalled`: a phase has waited for over an hour.
  The text names what it waits for: a rollout that is held or halted, or
  live edges that do not run the phase's revision (at most 5 are named).
  Edges that are not live are not waited for, so fix such an edge or stop
  it.
- `platform_secret_previous_key_accepted`: a rotation completed over an
  hour ago, but some live edges still run a config that accepts the
  retired key. Before that hour is over only `previous_key_accepted_by`
  in the `GET` answer names them, so after a leak check that it is gone.
- `platform_secret_rotation_unreadable`: another build stored a rotation
  this one cannot read; it is left alone.

If a live edge runs an older config during phase `sign`, even briefly (a
watchdog revert, a restart from its last good config), it signs with the
previous key again. Before the phase has settled this only starts the 90s
over. After that, the rotation notices it (`fell_back_at` in the answer, a
WARN in the log), does not retire the key, and starts the 37 minutes over
once every live edge is back.

`POST /api/v1/platform_secret/rotation/abort` works in phase `accept`
only, before any edge signs with the new key. Later it answers 409
`rotation_not_abortable`: let the rotation finish and start another. A
second `POST` while one runs answers 409 `rotation_in_progress`.

What to know before you start:

- There is no emergency variant that cuts the old key off at once. Until
  every edge runs the retirement (about 57 minutes in the default lane),
  whoever has the old secret can still forge clearances.
- An edge built before this rotation knows one key only. Until it runs phase
  `sign` it challenges again the visitors an upgraded edge cleared with
  the new key; from then on it challenges again every visitor cleared with
  the previous key, its own included, for up to about 37 minutes. Upgraded
  edges accept its clearances throughout. This costs visitors extra
  challenges and opens nothing new: like every other edge, it accepts
  clearances forged with a leaked old secret until it stops using that
  key. Upgrade every edge first.
- An edge that is cut off from the control plane past the retirement goes
  on issuing clearances with the old key; other edges refuse them.
- There is no flag and no metric. Each step is in the log (`platform
  secret rotation started`, ..., `platform secret rotation complete: the
  previous key is retired`), and an edge logs a challenge key it cannot
  read as `accept-only challenge keys ignored`.

## The crypto report

`GET /api/v1/crypto` lists the keys and algorithms the control plane knows
of: what each is for, when it ends, and whether a quantum computer would
break it. It needs a token that may read globally. The same report is
available without a running control plane, from the files and flags a start
would read; it writes nothing and contacts nobody:

```sh
curl -s -H "Authorization: Bearer $TOKEN" $API/crypto \
  | jq '.summary, (.items[] | select(.status != "ok") | {name, status, reason})'

$PLATFORM control -crypto-report -crypto-report-format text \
  -store-file cp/store.json -admin-token-file admin-token -signing-key-file signing-key -dev-ca
```

Give `-crypto-report` the flags the control plane runs with, and run it as
the same user (it must read the same files). The format is `json` unless
`-crypto-report-format text` says otherwise. The exit code is 0, or 1 when
an item is `bad` or a start with these flags would fail, and 2 for a usage
error, so it fits a cron job.

Each item has a `section`, a `name`, a `status` and a `reason`, and where
they apply `algorithm`, `params`, `key_id`, `fingerprint` (of what,
`fingerprint_of` says), `used_for`, `count`, `counts`, `created_at`,
`not_after`, `days_left` and `quantum`. The sections cover the signing
keys, the API listener's TLS, the dev CA, the ACME account key, the zones'
certificates, the edges' identities and tokens, admin tokens, the audit
log's hash chain, tunnel credentials, access service tokens, the platform
secret, the key exchange of every link, the edges' own alarms, the
toolchain, and the process that wrote the report. `summary` counts them.

It is an inventory, not an audit. It does not see the edges' own listener
certificates and keys, private origin CAs (`origin_ca_pem`), connectors'
private key files or the keys each edge trusts, and `ok` means that no
known problem was found, not that a key is safe.

How to read it:

- **`status` is about what to do**: `bad` is broken or about to be
  (expired certificates, a dev CA with 30 days or less, edges that cannot
  read or trust their last good config, plaintext admin or control links),
  `warn` needs a plan (certificates near their end, legacy or soon
  expiring admin tokens, a shared edge token, expired node tokens, edges
  that accept unsigned configs, a stalled secret rotation, a pending ACME
  key, a link that fell back to a classical key exchange).
- **`quantum` is about algorithms**: `post_quantum`, `hybrid`,
  `not_post_quantum` or `symmetric`. A `not_post_quantum` signature or
  certificate does not raise a status: today most signatures and every
  certificate the platform issues are, which is known and not urgent. Key
  exchange, the part that recorded traffic depends on, is hybrid where
  both sides support it. Losing it does raise the status (`warn`): on a
  link between the platform's own parts, or in the TLS defaults of the
  control plane or an edge.
- It says where it cannot know: `notes` lists what an offline report, a
  token without the admin role or `platform dev` leaves out. For 90s after
  a control-plane start, edges that have not reported yet are missing, and
  so are their alarms: `notes` and the item `edges` say so, but its status
  can still be `ok`. After that an enrolled node that has not reported counts
  as not reporting (`warn`); an edge that uses the shared edge token is known
  only from its first report. Edges do not report which signature algorithms they
  require, so an item can say that requiring one is possible, not that it
  is done.

No item holds a secret, a key or a digest of a secret. The items on admin
tokens, join tokens, node tokens and the shared edge token, and the paths
of key files, are shown to admin tokens only. A `-dev-ca` that ends within
a year is also logged as a WARN at start: there is no way to replace it
without a break, so plan one.

## Analytics

`GET /api/v1/analytics` (and per zone, `GET
/api/v1/zones/{zone_id}/analytics`) returns `partial` for results with
missing data and, for the platform, `ingestion` counters. In this
revision the control plane queues every edge summary from its start: an
edge that reported twice in its first seconds (for example a periodic
report and the final report of a graceful stop) used to lose all but the
last, silently. When the control plane does drop summaries (a stalled
collector), `hub_evicted` and `gaps` count them and the affected minutes
read `partial`. A negative `-analytics-interval` (for example `-1s`)
disables analytics instead: summaries are not queued and nothing is
counted, and both analytics endpoints now say so instead of returning a
window of zeros: HTTP 404 with the error code `not_configured` and the
message `not configured: analytics is not collected (the collector is
disabled: negative -analytics-interval); there are no traffic figures and
no gap counts`, with no totals and no gap counters (a bad `since`,
`until` or `step` is still 400 `bad_request` and an unknown zone 404
`not_found`, checked first). The control plane logs at start, once, INFO
`analytics collector disabled (negative analytics interval): edge
telemetry summaries are not collected and analytics queries answer that
analytics is not configured` (`component=analytics`). An enabled
collector before its first pass still answers 200 with `partial` true.
Edges also no longer silently lose an observation that is being recorded
at the moment they end a telemetry interval (at every periodic report,
15s by default, and at the final one): rotation waits up to 250ms for
writes in progress (a request is recorded when it completes, so one
still running simply counts in the next interval); a summary whose
interval could not settle within 250ms is marked truncated and the edge
warns `telemetry interval ended with an observation still in progress;
its summary is marked truncated`.

**Numbered summaries.** Edges of this revision number their summaries:
`boot` (16 random hex characters, new at every edge start), `seq` (1, 2,
... per telemetry interval) and `final` (on the summary of the report
sent at a graceful stop). For such edges the numbers decide, and two new
`ingestion` counters say what they show:

- `missing_summaries`: summaries the numbering shows never arrived (lost
  in transport, dropped by the Hub or rejected), including an edge's
  first summaries lost after a control-plane start (an estimate for an
  edge first seen with `seq` above 1: only those that ended after the
  control plane started count). Each loss is also a gap (`gaps`) with its
  minutes `partial`.
- `unplaced_gaps`: gaps that could not be placed in time because the
  edge's clock went back; each also counts in `gaps`, and the minute of
  the summary that showed it is `partial` instead.

A run of numbers with no skip is no gap even if the times jump (a clock
step), and a clean restart (`final` arrived, the new boot starts at 1) is
none either. A boot that stops reporting without its `final` summary lost
its last interval: that counts in `gaps` (not in `missing_summaries`,
since its number is unknown) once the edge reports again under a new boot,
or once the control plane no longer counts it as live (`-live-window`,
default 90s after its last poll or report), so a crashed or decommissioned
edge is no longer silent. An edge that delivers nothing for longer than
the live window and then continues (a suspended host) is counted once as
such a gap.

At a graceful stop the edge hands its final report to the control plane
at once and retries a failed delivery (50ms, doubling up to 500ms) for up
to 3s (2s before). A report already in flight when the stop begins still
gets up to 2s, and the drain takes up to 10s, so a stop takes at most
about 15.5s. If the final report is still not delivered, the edge
increments `edge_report_errors_total` and warns `final status report not
delivered; the traffic of the last telemetry interval is missing from the
control plane's analytics` with `err`, `attempts`, `within`,
`interval_start`, `interval_end`, `requests`, `dns_queries`, `boot` and
`seq`. The counter is incremented after the admin listener stopped, so a
stopping edge's undelivered final report is visible only in its WARN log
line (and, for numbered edges, as a gap on the control plane).

**Edge send times and clock offsets.** Edges of this revision stamp
every poll and report request with their clock at the moment they send
it (`"sent"`, UTC with nanoseconds, about 40 bytes a request; no flag).
The control plane keeps it with the time it received the summary, and
uses the difference as the edge's clock offset (the true offset less at
most that request's transit):
- **Placement.** A summary from such an edge whose offset is more than
  1s either way is filed in the minute it was served on the control
  plane's clock: its End moved by that offset, which places it when the
  control plane received it less how long before sending it the summary
  ended. Each summary uses its own request's offset, so a clock step
  (NTP) is followed at once. Edges within 1s of the control plane
  (NTP-synced) keep the minute of their End on their own clock, as
  before. Before this revision every summary was filed by its edge's
  clock: an edge 90s behind had its traffic filed 90s early, so a minute
  the API had already answered as complete (`partial` false) could gain
  requests afterwards, and an edge 3m30s ahead had every summary dropped
  as `future`. The partial minutes of a gap are moved the same way, and
  `late` and `future` are judged on the placed minute. A summary is
  placed once, when it is collected; no count moves afterwards.
- **First sight.** For an edge first seen with `seq` above 1, the
  estimate of how many of its summaries were lost after the
  control-plane start now uses the largest offset its requests show
  (send time, or the status's own time when that is larger), so a
  status that waited for a poll no longer reads as a clock offset.
- **Bounds.** A send time more than 24h from the receive time is
  ignored and counted in the new `ingestion.send_times_ignored`; that
  summary is then treated like one from an older edge. A `sent` that is
  not an RFC 3339 time makes the request malformed (400), as a malformed
  status time does. The stamp is outside the summary, so the 64 KiB
  summary limit and the Hub's 32 MiB backlog are unchanged.

Edges of older builds send no time: for them the offset comes from the
status's time, and their summaries stay filed by their own clock. A
control plane of an older build ignores the field.

**What is still not counted or exact.** Edges of older builds do not
number their summaries: for them a first summary lost after a
control-plane start stays silent, and a lost final report shows only in
the edge's log. Summaries that ended before the control plane started are
neither counted nor marked. The count for an edge first seen with `seq`
above 1 is an estimate: for an older edge, when the only status received
from it waited for a poll and the edge then sends nothing more,
summaries that ended up to that wait before the control-plane start can
be counted missing; for an edge that stamps its send time the estimate
is short by that one request's transit (seconds at worst), and an edge
whose clock steps back between building a status and sending it, on its
first request after a control-plane start, can still be counted that
way. A synced edge's summary whose request took more than 1s (a
reconnect after a control-plane restart, for example) is placed up to
that transit after it ended, never after it arrived. An edge can still
misreport its send time (within 24h), status time, interval times or
numbers: that moves its own placement and its first-sight estimate, and
so the global `gaps`, `missing_summaries` and partial minutes, never
another edge's figures. A late summary that fills a counted gap does not
un-count it. The counters are on `GET /api/v1/analytics` only; there
is no control-plane metric for them.

## Edges and settings they do not know

The control plane sends every edge the whole config. A newer control
plane can put a setting in it that an older edge does not know. This
section says what the edge does then, how you see it, and in which order
to upgrade and downgrade.

**Order: every edge first, the control plane last, connectors after
that.** An edge can always read the configs of an older control plane. In
the other order a new setting has no effect on the edges that do not know
it, and such an edge can refuse to serve a zone.

**What an edge does with a setting it does not know:**

| Case | What the edge does |
|------|--------------------|
| The setting is safe to leave out | It serves without the setting, uses everything else in the config, and reports the setting's name in `ignored_settings` |
| The setting is not safe to leave out, and a zone uses it (a restriction, for example) | It refuses the traffic of that zone that the setting is about: HTTP and HTTPS requests get 503 `edge_too_old`, DNS queries get REFUSED. It serves all other zones, and reports what is missing in `unmet_requirements` |
| The config as a whole needs a newer edge (a new config schema) | It refuses the config and keeps its last good one. The rollout halts |
| The edge is **older than this version** | It refuses the whole config, for all zones, whatever the setting is, and keeps its last good one (`edgeconfig: digest mismatch`). The rollout halts |

The person who adds a setting to the platform decides which of the first
three cases it is; the control plane then marks the config by itself. No
setting of this version needs the second or the third case.

What a zone needs has a name. A name that starts with `dns:` is about the
zone's DNS answers; every other name is about its HTTP and HTTPS requests.
A setting that is about both has two names, one of each kind.

**503 `edge_too_old`** (any name without `dns:`). The response has
`X-Edge-Error: edge_too_old` and `Cache-Control: no-store`. It is the
answer to every valid request for the zone's hosts, over HTTP and HTTPS,
WebSocket upgrades included. The zone's DNS answers and TLS handshakes stay
as they are, so some of its visitors still arrive at this edge and get the
503 until you upgrade it. Certificate checks by a CA (ACME http-01) are
still answered. The answers count in
`edge_errors_total{code="edge_too_old"}` and in `EdgeTooOld` in the `proxy`
part of `/status`.

**DNS answer REFUSED** (a name that starts with `dns:`). The edge answers
every DNS query for the zone's name and all names below it with REFUSED and
no records, over UDP and TCP. A resolver then tries the zone's other
nameservers. HTTP and HTTPS requests that arrive are served as usual. The
answers count in `edge_dns_queries_total{rcode="REFUSED"}`. Know two
effects:

- A certificate check through DNS (ACME dns-01) that asks this edge fails.
  If every edge refuses the zone, that kind of check cannot succeed.
- REFUSED answers to one client network share one budget of the DNS rate
  limit (20 per second by default, see [Edge limits and DNS
  defenses](#edge-limits-and-dns-defenses)). A large resolver that asks for
  more gets some queries dropped or answered truncated, and after a minute
  the alarm `dns_rrl_active` is raised, although there is no attack. It
  ends when you upgrade the edge.

In both cases the edge raises the alarm `load_warnings`, and its `warnings`
on `/status` name the zones, at most 8 of each kind, and count the rest:

```text
proxy: zone example.com needs "x-example", which this edge does not have: its requests are answered 503 edge_too_old; upgrade this edge
dns: zone example.com needs "dns:x-example", which this edge does not have: its DNS queries are answered REFUSED; upgrade this edge
```

Neither counts as a fault of a new revision: they halt no rollout, and the
edge does not go back to its previous config because of them.

**What an edge reports**, on its own `/status` and in `edges[]` of `GET
/api/v1/config/status`:

| Field | Meaning |
|-------|---------|
| `max_schema` | the newest config schema this edge can read (now 1). An edge without the field is older than this version |
| `ignored_settings` | settings of its config that it does not know and leaves out, as paths such as `zones[].settings.x_example`. A path never holds a value |
| `unmet_requirements` | what some zones need and the edge does not have. For a name that starts with `dns:`, the DNS queries of those zones get REFUSED; for every other name, their requests get 503 |

The two lists hold at most 8 entries and are absent when there is nothing
to say. The edge also logs INFO `the config holds settings this edge does
not know and ignores: a newer control plane wrote it`, once per config,
with `epoch`, `rev`, `digest` and `ignored_settings`. Ignored settings
raise no alarm.

**Lines about edges in `warnings` of `GET /api/v1/config/status`.** They
name connected edges only. When every edge is up to date, runs the current
config and has refused no other, only the `zone hsts` lines can show.

| Line starts with | Meaning | What to do |
|------------------|---------|------------|
| `edge_refuses_config: edge E refused revision N ...`, or `... refused a config that it could not read ...` | this edge refused a config, or went back from it because of faults. The line says what the edge runs instead: an older config, which it serves for all zones, or nothing. It gets no change until it accepts one. A rollout stops when this edge refuses its revision, certificate renewals included. The line repeats the edge's own reason | Do what the line says: upgrade the edge, fix what the reason names, or stop the edge if nobody needs it. After you stop an edge, wait until the line is gone, about 90 seconds (the control plane's `-live-window`). Then, if the rollout stopped, make any write (for example `PATCH /api/v1/zones/{zone_id}/settings` with `{}`) and approve its revision if the rollout holds it (`POST /api/v1/config/rollout/approve`). An edge that went back because of faults takes only a later revision: it always needs that write |
| `edge_refuses_config: edge E refused a config that claimed to be revision N ...` | the control plane has not sent this edge that revision since it started. Something else may answer the edge in its place, or the control plane sent the revision before its last restart. This refusal alone stops no rollout (see [Answers that an edge does not trust](#answers-that-an-edge-does-not-trust)) | Check the way between the edge and the control plane: the edge's `-control` URL, DNS and proxies. If the control plane sent the revision before a restart, do what the row above says |
| `earlier_edges: N connected edge(s) run an earlier build: ...` | these edges are older than this version and refuse a whole config that holds a setting they do not know | Upgrade them before you upgrade the control plane again |
| `ignored_settings: N connected edge(s) ignore settings ...` | these edges serve without the named settings | Upgrade them to use the settings |
| `unmet_requirements: N connected edge(s) do not have what some zones need: ...` | for a name that starts with `dns:`, these edges answer the DNS queries of the zones that need it with REFUSED; for every other name, their requests with 503 `edge_too_old`. They serve all other zones | Upgrade them soon: visitors get errors |
| `zone hsts: ...` | see [HSTS](#hsts) | |

`edge_refuses_config` has one line per edge, at most 20, and then one that
counts the rest. The control plane also logs each refusal once (WARN), or
twice if its line changes from the second form to the first, and new ones at
most once a minute for all edges together. The other lines name at most 5
edges and count the rest.

### Checking a config file against an edge version

`platform check-config` reads a config file the way an edge of the same
version does. Run it with the program of the version you want to know
about. An edge's saved config is `<state-dir>/lkg.json` (mode 0600, so run
it as the edge's user). Check only files from places you trust: the program
decodes the file before it checks the signatures, and a small compressed
file can take gigabytes of memory.

```sh
$PLATFORM check-config -config-file <state-dir>/lkg.json
```

Its report has these fields when there is something to say:

| Field | Meaning |
|-------|---------|
| `ignored_settings` | an edge of this version would run the file without these settings. A newer control plane wrote them |
| `dropped_settings` | these names are in the file, but its digest does not cover them: a typing mistake in a file written by hand, or something added to the file later. They have no effect |
| `unmet_requirements` | what zones in the file need and this version does not have. The zones are named under `warnings.proxy` (503) and `warnings.dns` (REFUSED, names that start with `dns:`). The field is there only if the file passed the checks of its schema, digest and signatures |

The first two have at most 32 entries each and are also under
`warnings.config`, in words. None of the three makes the check fail: `ok`
stays true and the exit code 0, because an edge would load the file. A
program older than this version says `"ok": false` with `digest mismatch`
(exit 1) when a control plane wrote a setting into the file that the
program does not know.

### Upgrading an edge

An edge starts from its saved config. If that config already holds
settings that the new version knows and the old one left out, **the
upgraded edge uses them as soon as it starts**: there is no new revision,
no rollout stage and no trial minute for them. So upgrade one edge first
and look at it, then the others. `ignored_settings` of the edge, or
`check-config` with the old program, tells you before the upgrade which
settings that will be.

An edge that reads its config from a file you wrote yourself, without a
`digest`, is different: its saved copy does not hold the settings it did
not know. After the upgrade, raise `rev` in your file. Until then the edge
runs its saved copy, without those settings, also for a zone that needs
them.

### Downgrading an edge

An older version may not be able to read the saved config. For a program
older than this version that is so whenever the file holds a setting it
does not know. The edge then has nothing to serve: `/readyz` is 503, DNS
answers REFUSED, and the alarm `lkg_corrupt` is raised, until the control
plane sends a config without that setting. While the control plane is
away, that does not happen at all. So check first:

1. On the edge's host, run the **old** program on the saved config:
   `<old program> check-config -config-file <state-dir>/lkg.json`.
2. `"ok": true`: the old version can start from this file. Check that it is
   the config the control plane sends now: its `rev` is the edge's `target`
   in `GET /api/v1/config/status`. If the report lists
   `unmet_requirements`, the old version refuses the requests (503) or the
   DNS queries (REFUSED) of the zones it names. Then downgrade.
3. `digest mismatch`: the old version does not know a setting in the file.
   The message does not name it. Take the setting out for every zone or
   pool that uses it: `-zone-hsts=false` and one write for HSTS (see
   [HSTS](#hsts)), an update without `origin_ca_pem` for a pool. Let the
   rollout complete.
4. Wait until the edge has saved the new config. It does that after the
   config has run for a minute without faults, and logs `config passed the
   watchdog window; now last-known-good` with the revision. Then start
   again at step 1.

If an edge was downgraded without the check, start the newer version again:
the file on disk is unchanged and still good.

### Downgrading the control plane

- The older control plane sends only the settings it knows. What the
  store holds for the others is not sent, and is lost when it changes that
  object.
- **HSTS:** a build that had `-zone-hsts` off by default stops sending
  HSTS with its first write unless you give it `-zone-hsts`. A build
  without HSTS support does not know the flag and does not start with it.
- **The rollout state file** can hold settings that the older control
  plane does not know. It then does not use the file: ERROR `rollout: saved
  state unusable; learning the stable revision from the edges`. The `err`
  says `was written by a newer build of the control plane`, or `digest
  mismatch` if the older control plane is older than this version. It keeps
  the file as `<file>.unusable`. What the file recorded about a halted
  rollout and the change budget is lost. The next revision waits for your
  approval if most edges run settings that this control plane cannot send.
  Let all edges connect before you approve it. If `GET
  /api/v1/config/rollout` shows a `seed_hold`, the connected edges run no
  config of this store, and an approval sends the revision to every edge at
  once. (A build from before tunnel keys neither keeps the file nor waits:
  its next revision rolls out like any change.)

## Upgrade notes

### For this version

- **New order: every edge first, the control plane last.** That is the
  order for this upgrade and for every later one. New edges work with the
  control plane you run now. Why: see [Edges and settings they do not
  know](#edges-and-settings-they-do-not-know).
- **Edges older than this version must all be upgraded before you upgrade
  the control plane the next time after this one.** An edge of this
  version or later can read a config with a setting it does not know. An
  older edge cannot: it refuses the whole config, for all zones, keeps its
  old one, and halts every rollout. This version adds no such setting by
  itself, but the next one may. The status line `earlier_edges` says how
  many connected edges you still have to upgrade and names up to 5 of them.
  It does not see edges that are switched off or cut off: check those
  yourself.
- **`-zone-hsts` is now on by default.** Decide before you start the new
  control plane for the first time: HSTS settings that zones have stored
  can go out within seconds of that start, because the control plane makes
  writes itself, and browsers keep them for their `max_age`. List them
  first, and start with `-zone-hsts=false` if you do not want them sent.
  Nothing changes if you already run with `-zone-hsts`. The steps and the
  status lines are under [HSTS](#hsts). An edge without HSTS support
  refuses every config that carries HSTS: upgrade it before the control
  plane.
- **An edge can use new settings right at its start.** From this version
  on, an edge's saved config keeps the settings that the edge does not
  know. After an upgrade the edge uses them at once (see [Upgrading an
  edge](#upgrading-an-edge)).
- **Before you downgrade an edge**, run `check-config` of the *old* program
  on the edge's saved config (see [Downgrading an
  edge](#downgrading-an-edge)). An old edge that cannot read that file
  serves nothing until the control plane sends it a config it can read.
- **New in answers and reports:** `max_schema`, `ignored_settings` and
  `unmet_requirements` in `edges[]` of `GET /api/v1/config/status` and on
  the edge's `/status`; `ignored_settings`, `dropped_settings` and
  `unmet_requirements` in the `check-config` report; the edge error
  `edge_too_old` (503), and REFUSED as the DNS answer for a zone that needs
  something for its DNS that the edge does not have; and the status lines
  `edge_refuses_config`, `earlier_edges`, `ignored_settings` and
  `unmet_requirements`. The line `edge_refuses_config` replaces the `zone
  hsts: edge ...` lines about edges that refused a config, and is there for
  every refusal, whatever the reason. Change alerts that look for the old
  text.
- **Memory for large configs.** An edge needs more memory for a moment
  while it reads a config. Measured with a config of 50 MB: 380 to 410 MB
  more at the peak (295 to 320 MB before), in 1.0 to 1.2 s (0.8 to 1.0 s
  before). With a config of 5 MB: 40 MB more (30 to 34 MB before), in about
  0.1 s. A config that holds settings the edge does not know needs about
  twice the time and, at 50 MB, 460 MB. The edge then also keeps the
  received config, about 50 MB more for as long as it runs that config.
  These figures are for decoding alone. A whole edge that went from one 50 MB
  config to the next peaked at about 1.4 GB, or 0.7 GB when most of the size
  was certificates. Check the memory limit of edges with large configs before
  the upgrade.
- **Edges check the signatures before they decode a config** that comes from
  their control URL, if they have `-trusted-key-file` (see [Answers that an
  edge does not trust](#answers-that-an-edge-does-not-trust)). Nothing to
  do, and no other upgrade order: such edges work with control planes of
  earlier versions and of this one. Know this:
  - an edge that refuses a config because of its signatures asks for it
    again, at first within a second, later about every 16 seconds, and
    downloads it each time. Before, it asked once. `edge_rejects_total` goes
    up each time;
  - a config that something between the control plane and the edge rewrites,
    a JSON tool for example, is refused even if its content is the same;
  - an edge takes at most 256 MiB per answer, as sent. That matters only
    with a `-max-config-bytes` above the default;
  - the control URL, and a proxy in front of it, may send at most 64 KiB of
    response headers;
  - some reasons in `error` have new words: `edgeconfig: decode: not in the
    form a control plane writes: ...` and `edgeconfig: decode: cut short, or
    followed by something else`. Change alerts that look for the old ones.
- **A refusal halts a rollout only if the control plane has sent the edge
  that revision** since it started. Before, any answer that claimed to be
  the revision being rolled out, or the next one, halted the rollout. The
  price: if the control plane is restarted while an edge refuses its
  revision, the rollout halts by the apply timeout, not at once (see
  [Answers that an edge does not
  trust](#answers-that-an-edge-does-not-trust)). This needs only the new
  control plane, not new edges.
- **Origins may send at most 128 KiB of response headers** (before: 10 MiB).
  An origin that sends more gets its visitors a 502 (see
  [Origins](#origins-client-ip-tls-errors-and-private-cas)). Origins behind
  a tunnel keep their limit of 1 MiB.
- **Lines that Go's HTTP client writes by itself are debug lines now**, in
  every command. A peer could fill the disk with them.
- **Answers to requests with a body are cut less often.** A visitor who sent
  a body over HTTP/1 could get status 200 and an incomplete answer when the
  origin answered at once and sent the answer in parts. That is fixed. An
  origin that answers before the whole body has arrived can still have its
  answer cut.
- **Health checks of type `tcp` try two ports** when the origin has no
  port: 80 and 443, at the same time. The check passes if one of them
  accepts a connection. Before, the edge tried port 80 only. For an exact
  check, give the origin a port.
- **An edge ID may no longer hold control characters or invalid UTF-8.** It
  has 1 to 128 bytes. An edge with another ID does not start (for example
  `edge ID holds a control character`), and the control plane answers it
  with 400.
- **An edge that has no config at all takes a revision it once went back
  from.** That happens when it restarts without a usable saved config. It
  logs WARN `running a revision the watchdog reverted earlier: the edge ran
  no config`. An edge that has a config still never takes such a revision
  again.

### For tunnel keys, secret rotation and HSTS

- **`POST /api/v1/tunnels/{id}/rotate_secret` no longer cuts the old
  secret off at once.** It stays valid for 24 hours unless the body says
  otherwise. A script that rotates because a secret leaked must send
  `{"grace":"0s"}`. The answer has gained `warnings`, and its `tunnel`
  shows `previous_secret_expires_at` while the grace runs.
- **Order: every edge, then the control plane, then the connectors**, as
  [above](#for-this-version). An edge older than these features refuses
  every config that carries HSTS (see [HSTS](#hsts)). It accepts configs
  with the rest: tunnel keys and graces are unknown to it
  ([Tunnels](#moving-a-tunnel-from-its-secret-to-keys)), and during a
  platform secret rotation it challenges some visitors again
  ([Rotating the platform secret](#rotating-the-platform-secret)).
- **New flags:** `platform control -zone-hsts`, `-crypto-report` and
  `-crypto-report-format`; `platform connector -key-file` (one of
  `-key-file` and `-secret-file` is now required); `platform keygen
  -purpose connector`.
- **New routes:** `/api/v1/crypto`, `/api/v1/platform_secret/rotation` and
  `.../abort`, `/api/v1/acme_account` and `.../rollover`,
  `/api/v1/tunnels/{id}/keys` and `.../keys/{key_id}`,
  `/api/v1/tunnels/{id}/end_secret_grace`, and `PATCH
  /api/v1/tunnels/{id}`. Changes to the ACME account key and the platform
  secret need an admin token.
- **New answers:** zone settings always hold `hsts`; `GET
  /api/v1/config/rollout` (and the rollout in `/config/status`) has
  `signing_key_algs` and `sticky_halt`; the edges in `GET
  /api/v1/config/status` have `applied_digest`; tunnels show `auth`,
  `keys`, the end of a grace, `connections` and `warnings`.
- **New edge metrics:** `edge_tunnel_auth_total{method}`,
  `edge_tunnel_auth_failures_total{reason}` and
  `edge_tunnel_connections{auth}`. No new edge alarm.
- **New warnings on `GET /api/v1/config/status`:**
  `platform_secret_rotation_stalled`,
  `platform_secret_previous_key_accepted`,
  `platform_secret_rotation_unreadable`,
  `acme_account_key_rollover_unresolved`, `tunnel_key_signs_configs`,
  `other_content` (edges that run what a restored store no longer holds;
  see below), and lines that start with `zone hsts:` or `platform
  parameters:`. The last one says that the edges still run what was compiled
  before a restart although a flag such as `-edge-addr` or `-nameserver`
  changed (or the build did): make any write to publish it. If the latest
  revision was still rolling out or halted when the control plane stopped,
  the restart itself publishes the change, as a new revision.
- **A start without a usable rollout state file takes a new revision** and
  rolls it out in stages, also when nothing changed, because nothing says
  how the running one was compiled (WARN `rollout: edges may run the latest
  revision with other content ...`). It waits for your approval first if
  most edges run other content than this start compiles, as after a restore.
  A changed flag or build does that, and so does time: a purge from more
  than 7 days ago, or a tunnel secret grace or service token that ended
  since. The first start after an older build that was stopped during a
  rollout takes a new revision in the same way. Upgrade while
  `GET /api/v1/config/rollout` shows the rollout complete to avoid it. Do
  not restart again before that rollout completes: without a state file the
  next start takes one more revision and waits for your approval, which a
  further restart forgets. The unusable file is kept as `<file>.unusable`;
  it holds private keys, so delete it once the cause is clear.
- **Restoring the store from a backup.** Stop the control plane, put
  `store.json` back, leave the rollout state file (`store.json.rollout`) as
  it is, and start again; change nothing in the store in between. The
  restored data takes a new revision past every number that edges know, and
  rolls out in stages like a change. It waits for your approval instead if
  the state file is lost or came back with the backup, or if most edges
  already ran a newer revision than the file's stable one, because nothing
  tells what they run. Compare the restored data with what should be live
  before you approve: everything that changed since the backup is undone.
  Edges report `applied_digest` for that; earlier control planes ignore it.
  Edges that do not report it can keep the undone change. While such
  edges are in the fleet, neither restart the control plane again
  nor write anything between a restore and the approval: they cannot say
  that they run other content, so the restored data may then roll out in
  stages without an approval.
- **Rolling the control plane back to a build without these features.** Its
  first write publishes every tunnel without keys, modes or graces, and
  upgraded edges then refuse every connector that was started with
  `-key-file`, on
  `secret_or_key` tunnels too (their requests get 502
  `tunnel_unavailable`). So before the rollback, while this build still
  runs: move `key` tunnels back to `secret_or_key` or `secret` (that
  answers a new secret), restart every connector without `-key-file` on
  the current secret, and let every grace end; restart the control plane
  with `-zone-hsts=false`, make one write and let that rollout complete
  (see [HSTS](#hsts)); and let a platform secret rotation finish or abort
  it (if one is running, the old build goes on publishing valid configs,
  but does not continue it). Tunnels the old build changes lose their mode
  and keys for good.
- **Rolling forward again.** The new build notices that another build may
  have compiled the running config and publishes those tunnels again in one
  revision (WARN `tunnels: another build may have compiled what the edges
  run, ...: published them again`). It passes the normal rollout, and an
  `If-Match` from before gets one 412 for those tunnels.
- **An edge downgraded to a build without HSTS support while its last good
  config holds HSTS** cannot read that file and serves nothing until a
  config without HSTS reaches it (see [Downgrading an
  edge](#downgrading-an-edge)).

### For the wave 2 start

- **Post-quantum config signatures (ML-DSA-65).** Nothing changes until
  you add an ML-DSA-65 key: `platform keygen -alg mldsa65`, then the
  dual-sign, trust, require order of
  [Config signatures and trust](#config-signatures-and-trust). Add the
  key to the control plane while the rollout is complete: that restart
  ignores the ed25519-only rollout state file once (ERROR `rollout: saved
  state unusable; learning the stable revision from the edges`) and
  rolls out a new, dual-signed revision in stages, in some cases after
  your approval (dual-sign step). Edges of
  earlier builds accept dual-signed configs but refuse to start with an
  ML-DSA-65 `-trusted-key-file`; upgrade an edge before giving it one.
  Dual-signed configs are about 4.4 KiB larger (`-max-config-bytes`
  counts the signatures).
- **`control plane serving` log line:** `signing_keys` now lists
  `<id>(<alg>)` (for example `6f81b7b62d86cce2(ed25519)`), not bare IDs.
  `GET /api/v1/config/rollout` `signing_keys` still lists bare IDs (their
  algorithms are in `signing_key_algs` since the revision after this one).
- **Enrolling edges answer on their admin address** (`/livez`, `/readyz`
  503, `/metrics`, `/status`) with the new metrics `edge_enrolling`,
  `edge_enrollment_attempts_total` and
  `edge_enrollment_failures_total{class}` and the alarm
  `enrollment_failed:<class>`, until the edge's own admin server takes
  over. A probe of the admin port while an edge enrolls now gets HTTP
  answers (before, the port accepted connections and never answered).
  A SIGTERM during an enrollment attempt now stops at once, without a
  last `enrollment failed; retrying` line.
- **`-control-kex require`** now works behind a classical `https://`
  proxy (only the control-plane handshake inside CONNECT must be
  hybrid), and its self-test now passes under
  `GODEBUG=tlsauth=no256ecc` or `tlsauth=pq` (the self-test uses an
  ML-DSA-65 certificate; operator certificates must still be of a type
  those settings allow, and the dev CA and ACME issue P-256). A proxy
  refusing CONNECT is logged as `assemble: the proxy refused CONNECT:
  <status>` and never raises `control_kex_refused`. An edge on
  `-control-kex require` that still has to enroll and whose self-test
  fails still exits 1 before any request; its error is now logged as
  `edge: assemble: enrollment failed: assemble: control plane not
  contacted: ControlKexRequire (platform edge -control-kex require) and
  the post-quantum self-test failed: ...` (the `configsync: enroll: Post
  ...` part is gone).
- **Analytics:** edges send `sent` with every poll and report; the
  control plane files a summary from an edge whose clock is more than 1s
  off in the minute it was served on the control plane's clock (before:
  by the edge's clock), and `ingestion` gains `send_times_ignored`. With
  a negative `-analytics-interval` both analytics endpoints answer 404
  `not_configured` instead of a window of zeros: dashboards that read
  that window must handle the 404. An older control plane ignores
  `sent`, so upgrading the edges first does no harm.
- **Tunnels:** no setting changes (the tunnel now runs on net/http's
  HTTP/2). Requests beyond a connector's 250 concurrent streams per
  connection now wait instead of failing with 502; a connector refuses to
  send its hello on TLS that HTTP/2 forbids (WARN `tunnel connection
  failed`).

### For the wave 1 follow-ups

- **Lists and pools are shared with no zone by default.** At start (once:
  a later start writes nothing), the control plane shares each list and pool stored by an earlier
  version with the zones whose stored rules reference the list, or whose
  routes use the pool (one transaction before anything is served; stored
  rules and routes are not changed; an INFO line per object, `list stored
  by an earlier version shared with the zones whose rules reference it`
  or `pool stored by an earlier version shared with the zones whose
  routes use it`). Objects no zone uses get `[]`: zone tokens cannot use
  them until an operator `PATCH`es their sharing. Every migrated object
  gets a new version, so an `ETag` fetched before the upgrade gets 412. A
  migration failure stops the start (`control: share the lists and pools
  of an earlier version with their zones: ...`). Create new lists and
  pools with `zones`, or share them after (see
  [Sharing lists and pools with zones](#sharing-lists-and-pools-with-zones)).
- **New `-require-sig-alg`** (edge and `check-config`). Nothing changes
  for ed25519-only edges. An invalid signature of a trusted algorithm that
  is not required no longer rejects a config, and `check-config`'s
  `signature_policy` and exit code follow the required algorithms. Watch
  the new alarm `lkg_corrupt`; the other new alarms,
  `sig_alg_unsigned:<alg>` and `sig_alg_requirable:<alg>`, appear only
  once a second algorithm is registered (only ed25519 was, in that
  revision); a last-known-good file that does not match
  its digest now raises `lkg_corrupt` (ERROR, with a `cause`) instead of
  an alarm-less error line. The control plane shows `unsigned_config` in
  its status warnings whenever it has no signing keys, before any edge
  reports.
- **`-tunnel-preauth-max` defaults to 1024** (was 256) and a full pre-auth
  table now evicts from the client group holding the most slots, exempt
  prefixes included. Budget up to about 570 MiB of edge memory for the
  default (about 570 KiB per slot, worst case: a client stalling a 256 KiB
  handshake message one byte short), and alert on
  `edge_conn_refused_total{listener="tunnel",reason="preauth_evicted"}`.
- Client key-exchange counts (`edge_tls_handshakes_total` paths `origin`,
  `probe`, `control_client`; `GET /api/v1/tls` path `acme`) drop by the
  handshakes that failed after the certificate check and, behind an
  `https://` proxy, by the proxy's own handshakes. Healthy direct setups
  see no change. Code that called `tlskex.Observe` or
  `tlskex.ObserveTransport` must use `tlskex.ObservedTransport` or
  `tlskex.TraceHandshakes`.
- Analytics: edge summaries carry `boot`, `seq` and `final`, and
  `ingestion` has `missing_summaries` and `unplaced_gaps`; older edges are
  judged by time as before. A graceful edge stop can take about 15.5s (the
  final report now gets 3s). Expect `gaps` to count an edge that stopped
  without its final report once it is no longer live (90s by default).
- Rollouts after a control-plane restart start each stage from the edges
  live at that moment; set `-rollout-seed-wait` to at least the edges'
  report interval plus their reconnect backoff.
- A token file replaced by a FIFO between a poll's check and its open no
  longer blocks the reload (unix): it is refused as `not a regular file`.

### For the wave 1 second batch

- The admin token files changed behaviour (see
  [Admin tokens and the audit log](#admin-tokens-and-the-audit-log)): a
  file that does not parse now keeps only its own tokens and no longer
  holds back other files' changes; an empty or blank file holds no token
  instead of failing; files with no token start; and a name or sha256 in
  two files refuses the newcomer at a reload. Alert on the ERROR lines
  ending in `(admin_tokens_stale)` and `(admin_tokens_conflict)`, and on
  the WARN ending in `(admin_tokens_empty)`.
- `GET /api/v1/config/status` `warnings` can hold admin token file lines
  (paths and token names, never secrets) and `unsigned_config`.
- Audit refusal entries: a method that is not a standard one is written
  as `OTHER`, and every field is capped as written; `platform audit
  verify` accepts logs written before.
- `platform keygen` prints `key id: <id> (ed25519)`.
- Edges with `-control` and without `-trusted-key-file` raise
  `unsigned_config`. Follow the trust-set order above before restarting
  edges with new trust files.
- New flags `-control-kex` and `-tunnel-kex` (edge), `-kex` (control,
  connector), all `prefer` by default: nothing is refused until you set
  `require`. New edge metrics `edge_tls_handshakes_total` and
  `edge_tunnel_kex_classical_untracked_total`, new endpoint
  `GET /api/v1/tls`, and the key-exchange alarms above.

### For the earlier wave 1 revisions and the Go 1.27.5 move

- Edges cap connections per client by default (above): exempt load
  balancers and NATs first. Tunnel connectors behind one NAT also share
  the per-address pre-auth bound and reconnect slowly after an edge
  restart unless the NAT's prefix is exempt.
- A tunnel connection must finish its TLS handshake and hello within 5s
  (10s before); connections over the pre-auth bounds are reset instead of
  waiting.
- A legacy admin token file must hold printable ASCII without spaces,
  quotes, braces or brackets, or the control plane does not start; a
  legacy token starting with `#` reads as a comment, so its file holds no
  token. Re-issue other tokens with `platform token new`.
- Admin token files are re-read within `-admin-token-reload` (5s) of a
  change; deleting one revokes its tokens. (Then a file that did not
  parse held back the whole reload; now each file is applied on its own,
  above.)
- `platform control` now keeps a hash-chained audit log, `audit.jsonl`
  next to `-store-file` (`-audit-log`). The control plane does not start
  when it cannot open that file, and its directory must stay writable for
  rotations; API changes are refused with 503 `audit_unavailable` while
  the log cannot be written. Archive `audit.jsonl.1` after each rotation
  (WARN `audit log rotated; ...`), or changes stop when the file is full
  again.
- Origins receive `X-Real-IP` and `True-Client-IP` from the edge, never
  from the visitor.
- Upgrade every edge before any pool gets an `origin_ca_pem` (above).
- The platform now builds with Go 1.27.5, whose defaults differ from Go
  1.24's in ways operators can see:
  - **SHA-1 in TLS 1.2.** The edge refuses SHA-1 handshake signatures in
    TLS 1.2 (RFC 9155; Go's `tlssha1` default since 1.25). An origin that
    can sign its TLS 1.2 handshake only with SHA-1 gets 502
    `origin_tls_invalid`, logged as `remote error: tls: handshake
    failure`, and fails its health checks; fix the origin.
    `GODEBUG=tlssha1=1` in the edge's environment is a stopgap for the
    whole process: visitors' TLS 1.2 handshakes may then use SHA-1 too.
  - **IPv6 addresses in URLs need brackets** (`https://[2001:db8::5]:8443`,
    Go's `urlstrictcolons` default since 1.26). `platform edge -control`,
    `platform connector -origin` and `platform control -acme-directory`
    with an unbracketed address now stop at start with an invalid-URL
    error.
    net/http would read such an `HTTPS_PROXY` or `HTTP_PROXY` as a proxy
    at host `http`, or ignore it, so `platform edge` with `-control` and
    `platform control` with `-acme-directory` refuse one at start.
  - **GOMAXPROCS follows the container's CPU limit** and changes while the
    process runs (a resize, a CPU affinity change). The per-zone policy
    CPU share, a quarter of GOMAXPROCS, follows within a second. Under a
    CPU limit below the host's CPU count, GOMAXPROCS is now the limit
    rounded up (at least 2), so each zone gets a quarter of that, not of
    the host's CPUs.
  - **Origin TLS key exchange.** Toward an origin without post-quantum key
    exchange that supports P-384 (OpenSSL's default), the edge now uses
    P-384 instead of X25519 (Go 1.27's curve order), 2 to 2.5 times the
    edge's CPU per new handshake, and an origin that accepts only X25519
    and P-256 costs one more round trip in TLS 1.3. Visitors are not
    affected: the edge takes the client's choice.

## Commands

`platform help <command>` lists a command's flags. Every command takes
`-log-level`; logs are text on stderr. Use `-log-level debug` only for a
short time: it includes lines of Go's HTTP library about what a peer sent,
and a peer can cause any number of them. Exit codes: 0 success, 1 failure,
2 usage error. Secrets (tokens, keys) are only read from `*-file` flags.

| Command | What it does |
|---------|--------------|
| `platform dev` | the control plane and one edge in one process, for local use (state in `.platform-dev/`; `-mldsa` dual-signs with an ML-DSA-65 key too) |
| `platform control` | the control plane: REST API, config distribution, enrollment, certificates, rollouts, analytics; `-crypto-report` prints the crypto inventory and exits |
| `platform edge` | an edge: authoritative DNS, HTTP and HTTPS proxy, tunnels; from a control plane (`-control`) or a static file (`-config-file`) |
| `platform connector` | a tunnel connector next to a private service; dials out to edges (`-edge`, repeatable) and authenticates with a key (`-key-file`) or the tunnel's secret (`-secret-file`) |
| `platform keygen` | writes a config signing key (`-out FILE`, never overwritten) and its public key `FILE.pub`: Ed25519 by default, ML-DSA-65 with `-alg mldsa65`; `-purpose connector` makes a tunnel connector's key pair instead |
| `platform check-config` | loads a config file as an edge of the same version would and prints a JSON report; exit 1 if an edge would reject it |
| `platform token new` | prints a new admin API token and its token file line (`-name`, `-role`, `-zones`, `-expires`) |
| `platform audit verify` | checks the hash chain of an audit log (`-file`, `-prev`); exit 1 at the first broken line |
| `platform version` | version, commit and Go version |

For example, `platform check-config -config-file .platform-dev/edge/lkg.json
-trusted-key-file .platform-dev/signing-key.pub` checks the dev edge's
last-known-good config (written once a revision has run for a minute
without faults). Under `platform dev -mldsa`, add `-trusted-key-file
.platform-dev/signing-key-mldsa65.pub -require-sig-alg mldsa65` to check
it as the dev edge does.

## Development

Every target runs the go command under your `GOTOOLCHAIN` (`auto` unless
you or your Go installation set it), so with the toolchain `go.mod` names:
go1.27.5, or a newer local one:

| Target | |
|--------|--|
| `make build` | static `bin/platform` with the version and commit stamped in |
| `make test` | every test |
| `make race` | every test under the race detector |
| `make vet` / `make fmt` | `go vet`; fail if a file needs `gofmt` |
| `make archtest` | the import rules and the data plane's no-panic rule |
| `make e2e` | the end-to-end tests (`internal/e2e`) |
| `make replay` | the incident replays under the race detector; report in `bin/replay-report.md` |
| `make cover` | a coverage profile in `bin/cover.out` and the total |
| `make vuln` | `govulncheck` (latest, through `go run`, so `go.mod` does not change; built with the toolchain the module's go commands use, `go env GOVERSION`): known vulnerabilities the code reaches; `VULNDB=file:///dir` uses a local copy of the database instead of vuln.go.dev |
| `make dev` | `go run ./cmd/platform dev` |
| `make clean` | removes `bin/` (not `.platform-dev/`) |

The end-to-end tests start a complete platform in process with
`internal/testenv` (control plane, API on 127.0.0.1:0, edges with real
listeners) and test it as a visitor and an operator would:

```go
env := testenv.Start(t, testenv.Options{Edges: 2})
zone, _ := env.CreateZone("example.test", map[string]any{"ssl_mode": "flexible"})
_, rev := env.CreateRecord(zone.ID, model.Record{Name: "www", Type: "A", Content: "192.0.2.10"})
env.WaitApplied(rev)
answer := env.DNS(0).Query("www.example.test", dns.TypeA)
```

## Repository layout

```
cmd/platform/          the platform binary: one subcommand per mode, flags and wiring only
internal/
  assemble/            composition root shared by cmd/platform and testenv
  model/               desired-state types and their validation
  store/               the desired-state store (memory + JSON file)
  compile/             desired state -> edge config (pure, deterministic)
  edgeconfig/          the contract between control plane and edges (versioned, signed)
  configsync/          config distribution: Hub, HTTP long-poll source, enrollment, files
  control/             control-plane services and background loops (publisher, rollout, certificates, fleet)
  api/                 the REST API
  rollout/             staged rollouts, health gates and change-size guards
  certs/               dev CA, ACME issuer, certificate parsing
  fleet/               provider-agnostic fleet scaling foundations
  policy/              the typed, cost-bounded rule language
  edge/                the data plane: DNS server, proxy, cache, security, health, tunnels, telemetry
  connector/           the tunnel connector
  tlskex/              TLS key exchange: per-link measurement, start-up self-test, post-quantum require
  testenv/             an in-process platform for end-to-end tests
  e2e/                 end-to-end tests
  conformance/         cross-component tests (control plane and edge agree)
  replay/              incident replays against an in-process fleet (tests only)
  archtest/            the architecture's import rules, as tests
docs/                  architecture, decisions, research
```

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): how it works: the planes,
  packages and their import rules, the data model, flows, the API, limits.
- [docs/DECISIONS.md](docs/DECISIONS.md): the decision log (D1-D60).
- [docs/research/](docs/research/): the capability map with its contracts
  (and what was built against each), opportunities and research notes
  behind the roadmap.
- [docs/research/replay-results.md](docs/research/replay-results.md): the
  incident replay results.
