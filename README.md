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
  signatures, fail static and last-known-good restarts, and traffic
  analytics;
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
- At start the files must hold at least one token, and a malformed file
  stops the control plane.

The files are checked every `-admin-token-reload` (default 5s; 0: never)
and re-read, all of them, when one changes. A reload is all or nothing:
if any file fails to parse or read, the whole reload is refused and every
file keeps its previous tokens, including tokens just removed from
another file. The control plane logs an ERROR `admin token reload failed;
the previous tokens stay in use` (once per attempt), and the next attempt
comes when a file changes again; nothing changes until all files parse.
So, without a restart:

- **rotate** a token: add a line for the new token under a new name (for
  example `ci-deploy-2`; names are unique across the files), wait one poll
  and check the log for `admin tokens reloaded`, hand out the new token,
  then remove the old line. A legacy file holds one token, so it cannot
  hold the old and the new one at once: move to a v2 file first;
- **revoke** a token: remove or comment out its line (a file of only
  comments holds no token), then check the log for `admin tokens
  reloaded`: the revocation takes effect only once every file parses;
- **revoke a file**: delete it; its tokens are revoked at the next poll.
  Remove its `-admin-token-file` flag before the next restart, which
  otherwise fails.

A reload may leave no token at all (every line removed, or every file
deleted). It is accepted with a WARN `admin tokens reloaded: the token
files hold no token; ...`; the API then refuses every call with 401,
and the control plane will not start again until the files hold a token.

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
`dropped`.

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

### Upgrade notes for this revision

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
  change; deleting one revokes its tokens. A file that does not parse
  holds back the whole reload, revocations in other files included
  (above).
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
- [docs/DECISIONS.md](docs/DECISIONS.md): the decision log (D1-D29).
- [docs/research/](docs/research/): the capability map with its contracts
  (and what was built against each), opportunities and research notes
  behind the roadmap.
- [docs/research/replay-results.md](docs/research/replay-results.md): the
  incident replay results.
