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
  platform's own DNS, http-01 from the edges). The ACME path is tested end
  to end against Pebble, a test CA, not yet against Let's Encrypt itself;
- an edge HTTP cache, security rule phases (a managed WAF, rate limiting,
  bot signals, access control) whose cost is bounded when rules are
  written and again at the edge, with a CPU share per zone; secure tunnels
  with an outbound-only connector;
- config distribution by HTTP long-poll, node enrollment with join tokens
  and per-node tokens that rotate safely, staged rollouts with health
  gates, change-size guards and a change budget over time, config
  signatures (every required algorithm must sign, and trusting a key of
  an algorithm that is not required never rejects a config; see
  [Config signatures and trust](#config-signatures-and-trust)), fail
  static and last-known-good restarts, and traffic analytics with
  numbered edge summaries, so lost summaries are counted;
- post-quantum hybrid key exchange (ML-KEM) offered first on every TLS
  link, measured on 8 paths (not on the edge admin listener or the
  connector's local origin) and enforceable on the platform's own links
  (see [Post-quantum key exchange](#post-quantum-key-exchange));
- defenses at the edge and the control plane: per-client connection caps,
  HTTP/2 stream limits and a write-stall timeout, bounded tunnel
  handshakes, an admin listener that can serve TLS, DNS response rate
  limiting and cookies, scoped and expiring admin tokens with a
  hash-chained audit log, client-IP headers set by the edge, origin TLS
  failures reported as such and per-pool private origin CAs (see
  [Admin tokens and the audit log](#admin-tokens-and-the-audit-log),
  [Edge limits and DNS defenses](#edge-limits-and-dns-defenses) and
  [Origins](#origins-client-ip-tls-errors-and-private-cas));
- an incident replay suite (`make replay`) that replays the fault classes
  behind past large outages against an in-process fleet: 17 scenarios.
  The results document records the whole suite at `bbf3c74` (16 of 16
  passed under the race detector). R8c, added since, passed 20 of 20
  race-detector runs on this tree together with R1, R1b, R2, R2b, R2c,
  R8a and R8b; the other nine scenarios were not re-run on it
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
HTTP/2 setup). When every slot is taken, a new connection whose client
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
built before this field rejects every config that carries a bundle
(`edgeconfig: digest mismatch`): it keeps serving its last good config,
for every tenant, and reports the rejection, which halts a staged
rollout. A bundle enters the published config as soon as an enabled route
targets its pool.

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
| `platform edge -control-kex` | edge → control plane | needs an `https://` `-control` (usage error `-control-kex require needs an https:// -control` otherwise). A refused handshake raises `control_kex_refused`; the edge keeps serving its last-known-good config, and an edge that has an identity but no such config stays not ready (`no configuration loaded`). An edge that still has to enroll (a join token, no saved identity) cannot: if the self-test fails it exits 1 (`enrollment failed`); if the control plane refuses the hybrid handshake it retries enrollment with backoff and serves nothing (no `/readyz`, metrics or alarms) until a handshake succeeds |
| `platform edge -tunnel-kex` | connectors → the edge's tunnel listener | a classical connector fails the handshake (logged at info with `kex_require=true`) |
| `platform control -kex` | the API listener: edges and admin tools | needs `-tls-cert-file` and `-tls-key-file` (usage error otherwise) and a passing self-test. A client without a hybrid is refused at the handshake, `/healthz` included |
| `platform connector -kex` | connector → edges | TLS 1.3 with a hybrid group only; the self-test must pass |

`require` means TLS 1.3 and the three hybrid groups only. With
`-control-kex require` behind an `https://` proxy, the edge's handshake
with the proxy itself must also be hybrid (net/http uses the same TLS
settings for it): a classical `https://` proxy fails every control-plane
request (`proxyconnect tcp: remote error: tls: handshake failure`) and
raises `control_kex_refused`, so use an `http://` proxy or a
hybrid-capable one. Turn `require` on for a
link once both of its ends run this revision, and check your admin tools
first: curl built with OpenSSL 3.0, for example, has no hybrid and gets
`curl: (35) ... sslv3 alert handshake failure` from a control plane on
`-kex require`.

**Self-test.** Each process runs two in-memory handshakes at start (about
a millisecond): one restricted to the hybrids and one with the defaults,
and both must negotiate a hybrid. When it fails, the edge raises
`pq_unavailable` and logs an error; the control plane logs an error; the
connector warns. With `require`, the control plane and the connector do
not start, and an edge on `-control-kex require` does not contact the
control plane at all (it raises `control_kex_refused` and keeps serving
its last-known-good config; an edge that still has to enroll exits 1).
One case still lets `require` run: `GODEBUG=tlsmlkem=0` removes the
hybrids from the defaults only, so `prefer` links go classical (and
alarm) while `require` links keep negotiating `X25519MLKEM768`. Two
settings fail the self-test although the key exchange is not at fault:
`GODEBUG=tlsauth=no256ecc` and `tlsauth=pq` forbid the self-test's ECDSA
P-256 certificate, so `pq_unavailable` is raised and the `require` modes
refuse to start (or, on the edge, to contact the control plane), even
where the links' own certificates are allowed and would negotiate a
hybrid.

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
  | `control_kex_refused` | with `-control-kex require`: the most recent control-plane request failed in the handshake, or was not sent because the self-test failed |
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
CA, ACME) are ECDSA P-256, operator certificates are whatever their files
hold (typically ECDSA, RSA or Ed25519; post-quantum certificates are
untested), and config signatures are Ed25519: none of these is
quantum-safe. Visitors, origins, health checks and the ACME CA are
measured but never forced: a hybrid-only rule there would refuse every
client or server without one. The edge's admin listener, DNS and the
connector's connections to its local origin are not measured. The
self-test checks this process, not its peers. See
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) §6i.

## Config signatures and trust

The control plane signs every config with each `-signing-key-file` key
(`platform keygen` writes Ed25519 keys); an edge given
`-trusted-key-file` keys checks the signatures before it loads a config.
`platform keygen` now names the algorithm on its key ID line (scripts
that read that line need updating):

```
public key: DhO+GGvujMjzxKjJkbUoiliBRSmlGCyP/4KBUOKyCbk=
key id:     3bee542bc42752b4 (ed25519)
```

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
start only. Today `ed25519` is the only algorithm the build knows, so
`-require-sig-alg` accepts `ed25519` alone, and the control plane signs
with ed25519 keys only (see the migration below). A trusted key file that
is not an Ed25519 public key stops the edge at start (for example
`unsupported trusted key algorithm RSA`, `no PEM block found`, or `this
is a private key; give edges the public key (the .pub file keygen
wrote)`); signing keys are checked the same way. A `-require-sig-alg` the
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
  signature. Unsigned configs are still accepted in this revision. The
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
- `lkg_corrupt` (new): the last-known-good file exists but cannot be read
  back intact: its content does not match its digest, it is truncated or
  not a config, it holds a schema newer than this build, or it cannot be
  read (permissions). It is not served, so until the source delivers a
  config the edge serves nothing. The remedy is the disk or whoever wrote
  the file, not the trust settings. Logged at ERROR `ignoring an
  unreadable last-known-good config; it is not served, and until the
  source delivers a config the edge serves nothing (alarm lkg_corrupt)`
  with `path`, `err` and `cause`; cleared when a new last-known-good file
  is written.
- `sig_alg_unsigned:<alg>` (new): `<alg>` is trusted but not required, and
  the live config or the config the last-known-good file holds has no
  valid signature of it: do not require it yet. Expected between trusting
  the algorithm and dual-signing.
- `sig_alg_requirable:<alg>` (new): `<alg>` is trusted but not required,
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
`sig_alg_*:ed25519` alarm appears. New edge metrics:
`edge_config_sig_unverified_total{alg,reason}` (configs accepted without a
valid signature of a trusted algorithm that is not required; `reason`
`unsigned` or `invalid`), and the gauges `edge_sig_algs_unsigned` and
`edge_sig_algs_requirable` (the number of each alarm). At start an edge
with trusted keys logs INFO `config signature policy` with `required`,
`trusted` and `trusted_not_required`.

**Rotating a key of one algorithm** (ed25519 today) is make-before-break:
restart the control plane signing with the old and the new key; add the
new public key to the edges (trusting it early is harmless while the
config carries no bad signature under its key ID); once
`keys_since` in `GET /api/v1/config/rollout` is set and the stable
revision and every edge's applied revision are at least `keys_since`,
remove the old public key from the edges (preflight below: a saved config
signed by the old key alone would be refused); then restart the control
plane with the new key only.

**Adding an algorithm** is trust, then dual-sign, then require. It is
not runnable in a production build: only ed25519 is registered, so a
trusted key file of another algorithm stops the edge at start
(`unsupported trusted key algorithm ...`, for example `ML-DSA-65`),
`-require-sig-alg` accepts only ed25519, and the `sig_alg_*` alarms and
`edge_config_sig_unverified_total` cannot fire. The procedure below is
rehearsed only with the test-only algorithm
(`TestTrustNewAlgorithmBeforeRequiringIt`, replay R8c):
1. The control plane signs with both algorithms. (Not possible yet: it
   signs with ed25519 keys only.)
2. Add a `-trusted-key-file` of the new algorithm to the edges and
   restart them one at a time. Steps 1 and 2 may come in either order:
   the edges keep serving their last-known-good config and accepting
   configs, and report `sig_alg_unsigned:<alg>` until dual-signed configs
   reach them.
3. Wait until every edge reports `sig_alg_requirable:<alg>`, that is its
   live and last-known-good configs are dual-signed. Do not act on it
   while `lkg_write_failed` is raised. Preflight each edge (below) with
   `-require-sig-alg <alg>`.
4. Restart the edges with `-require-sig-alg <alg>`. `ed25519` stays
   required on its own (`-require-sig-alg ed25519 -require-sig-alg <alg>`
   is the same). When adding a third algorithm later, keep the
   `-require-sig-alg` flags already given: only `ed25519` is kept without
   being named.
5. To retire `ed25519` later, the edges stop trusting it (remove its key
   files, keep `-require-sig-alg <alg>`) **before** the control plane
   stops signing with it.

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

**What it does not stop.** Until an algorithm is required its signature
protects nothing: a config stripped of it, or carrying an invalid one, is
accepted (only counted and alarmed). Whoever holds a trusted private key
of every required algorithm (the control plane) can sign any config.
Today that is one Ed25519 key: config authenticity is classical (not
quantum-safe) until a post-quantum algorithm is registered and required.
An edge
without `-trusted-key-file` accepts unsigned configs (`unsigned_config`
only warns). See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) §6j and
D31, D35.

## Analytics

`GET /api/v1/analytics` (and per zone, `GET
/api/v1/zones/{zone_id}/analytics`) returns `partial` for results with
missing data and, for the platform, `ingestion` counters. In this
revision the control plane queues every edge summary from its start: an
edge that reported twice in its first seconds (for example a periodic
report and the final report of a graceful stop) used to lose all but the
last, silently. When the control plane does drop summaries (a stalled
collector), `hub_evicted` and `gaps` count them and the affected minutes
read `partial`. A negative `-analytics-interval` disables analytics
instead: summaries are not queued, nothing is counted, and queries return
an empty window (every minute `partial`, as no collector pass covers it).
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

**What is still not counted or exact.** Edges of older builds do not
number their summaries: for them a first summary lost after a
control-plane start stays silent, and a lost final report shows only in
the edge's log. Summaries that ended before the control plane started are
neither counted nor marked. The count for an edge first seen with `seq`
above 1 is an estimate from the edge's clock offset; when the only status
received from it waited for a poll and the edge then sends nothing more,
summaries that ended up to that wait before the control-plane start can
be counted missing. A late summary that fills a counted gap does not
un-count it. The counters are on `GET /api/v1/analytics` only; there
is no control-plane metric for them.

## Upgrade notes

### For this revision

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
  once a second algorithm is registered (only ed25519 is, in this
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
    `platform connector -service` and `platform control -acme-directory`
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
`-log-level`; logs are text on stderr. Exit codes: 0 success, 1 failure,
2 usage error. Secrets (tokens, keys) are only read from `*-file` flags.

| Command | What it does |
|---------|--------------|
| `platform dev` | the control plane and one edge in one process, for local use (state in `.platform-dev/`) |
| `platform control` | the control plane: REST API, config distribution, enrollment, certificates, rollouts, analytics |
| `platform edge` | an edge: authoritative DNS, HTTP and HTTPS proxy, tunnels; from a control plane (`-control`) or a static file (`-config-file`) |
| `platform connector` | a tunnel connector next to a private service; dials out to edges (`-edge`, repeatable) |
| `platform keygen` | writes an ed25519 config signing key (`-out FILE`, never overwritten) and `FILE.pub` |
| `platform check-config` | loads a config file as an edge would and prints a JSON report; exit 1 if an edge would reject it |
| `platform token new` | prints a new admin API token and its token file line (`-name`, `-role`, `-zones`, `-expires`) |
| `platform audit verify` | checks the hash chain of an audit log (`-file`, `-prev`); exit 1 at the first broken line |
| `platform version` | version, commit and Go version |

For example, `platform check-config -config-file .platform-dev/edge/lkg.json
-trusted-key-file .platform-dev/signing-key.pub` checks the dev edge's
last-known-good config (written once a revision has run for a minute
without faults).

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
- [docs/DECISIONS.md](docs/DECISIONS.md): the decision log (D1-D41).
- [docs/research/](docs/research/): the capability map with its contracts
  (and what was built against each), opportunities and research notes
  behind the roadmap.
- [docs/research/replay-results.md](docs/research/replay-results.md): the
  incident replay results.
