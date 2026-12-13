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
- DDoS protection: beyond rate-limit rules and per-zone CPU shares, there is
  no attack absorption.
- A large WAF: the managed ruleset has 51 rules.
- Edge compute, storage or queues: these are research notes only.
- Security-audited: no third party has reviewed the code.
- Proven against Let's Encrypt: the ACME client has been run against Pebble
  only (see [Certificates from Let's Encrypt](#certificates-from-lets-encrypt)).

## Quick start

You need Go 1.24, `curl` (7.84 or later), `jq` and, for the DNS query,
`dig`. Build the binary and run the control plane and one edge in one
process:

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
| `platform version` | version, commit and Go version |

For example, `platform check-config -config-file .platform-dev/edge/lkg.json
-trusted-key-file .platform-dev/signing-key.pub` checks the dev edge's
last-known-good config (written once a revision has run for a minute
without faults).

## Development

Every target uses the local Go toolchain (`GOTOOLCHAIN=local`):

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
- [docs/DECISIONS.md](docs/DECISIONS.md): the decision log (D1-D18).
- [docs/research/](docs/research/): the capability map with its contracts
  (and what was built against each), opportunities and research notes
  behind the roadmap.
- [docs/research/replay-results.md](docs/research/replay-results.md): the
  incident replay results.
