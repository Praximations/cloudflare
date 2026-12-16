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
  signatures (every trusted algorithm must sign; see
  [Config signatures and trust](#config-signatures-and-trust)), fail
  static and last-known-good restarts, and traffic analytics;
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
  behind past large outages against an in-process fleet: all 16 scenarios
  pass under the race detector at this revision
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
one). To try changes without waiting, restart the control plane with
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
| `-conn-limit-exempt CIDR` | none | client prefixes exempt from the per-client caps, here and at the tunnel listener: a CGNAT range, a load balancer, connectors behind one NAT (repeatable, at most 1000) |
| `-response-write-idle-timeout D` | 60s | fail a response whose write to the client stalls this long (slow read, HTTP/2 zero window); time between writes (SSE, long polls) is not counted (0: off) |
| `-http2-max-streams N` | 100 | concurrent streams per HTTP/2 visitor connection (1 to 1000) |
| `-tunnel-preauth-max N` | 256 | tunnel connections in their TLS handshake or hello at once; more are reset |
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

`require` means TLS 1.3 and the three hybrid groups only. Turn it on for a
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
  `unknown`. The visitor and tunnel listeners count only completed
  handshakes, once per connection. And these alarms:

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

The rule: a config needs a valid signature for **every algorithm** among
the trusted keys (today only `ed25519`), and within one algorithm any
trusted key will do, which is how a key is rotated without downtime.
Signatures by keys an edge does not trust are ignored. A trusted key file
that is not an Ed25519 public key stops the edge at start (for example
`unsupported trusted key algorithm RSA`, `no PEM block found`, or `this
is a private key; give edges the public key (the .pub file keygen
wrote)`); signing keys are checked the same way. The control plane checks
every config it signs as an edge trusting its signing keys would, and
does not publish one that fails (`last_error` in
`GET /api/v1/config/status`).

Alarms:
- `unsigned_config`: `platform edge -control` runs without
  `-trusted-key-file`, so the edge loads configs without checking any
  signature. Unsigned configs are still accepted in this revision;
  the alarm, the start-up warning and, once an edge is known, the control
  plane's status line `configs are published unsigned: edges cannot verify
  them (unsigned_config)` say so.
- `lkg_untrusted`: the last-known-good config saved on disk fails
  verification at start. The edge does not serve it and stays not ready
  until a verified config arrives; the warn line names the file, the
  error and, for a missing signature, how to recover.

**Changing the trust set.** Edges read their trust files only at start.
Sign with the new key on the control plane first; add it to the edges'
trust files only after that (and remove an old key from them only after
the control plane stopped needing it). An edge restarted with a trust set
the control plane does not yet satisfy serves nothing: its saved config
fails (`lkg_untrusted`), and every config it receives is rejected
(`rejected` and `error` of that edge in `GET /api/v1/config/status`),
until the control plane signs with the new keys or the edge is restarted
with its previous trust files. **Before restarting an edge with new trust
files, check its saved config with them**, on that edge and as its user
(the file is mode 0600):

```sh
$PLATFORM check-config -config-file <state-dir>/lkg.json \
  -trusted-key-file new-1.pub -trusted-key-file new-2.pub
```

Restart only if the report says `"signature_policy": "accepted"` (exit
0). With a key the config is not signed by, it reads (abridged: the
report also has `epoch`, `rev`, `digest`, `schema`, `signature_key_ids`,
`verified` and `sections`):

```json
{"ok": false, "error": "edgeconfig: no signature from a trusted key (ed25519)",
 "signatures": [{"key_id": "65b60673d6ed884b", "alg": "ed25519", "trusted": false, "valid": false}],
 "trusted_algorithms": ["ed25519"], "signature_policy": "rejected", "missing_algorithms": ["ed25519"]}
```

(exit 1). `signature_policy` is `not_checked` without `-trusted-key-file`.
See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) §6j and D31.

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
its summary is marked truncated`. Two losses are still not counted: an
edge's first summary lost in transport after a control-plane start, and
a final report at a graceful stop that does not get through within 2s
(the edge then warns `final status report not delivered`).

## Upgrade notes

### For this revision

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
- [docs/DECISIONS.md](docs/DECISIONS.md): the decision log (D1-D34).
- [docs/research/](docs/research/): the capability map with its contracts
  (and what was built against each), opportunities and research notes
  behind the roadmap.
- [docs/research/replay-results.md](docs/research/replay-results.md): the
  incident replay results.
