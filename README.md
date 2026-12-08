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
  CNAME, TXT, MX, NS, SRV, CAA; proxied names answer with edge addresses);
- an HTTP and HTTPS reverse proxy with SNI certificate selection, routes by
  host and path, pools with four load-balancing strategies, active health
  checks, passive outlier ejection and pool failover;
- certificates from a built-in dev CA or ACME (dns-01 from the platform's
  own DNS, http-01 from the edges);
- an edge HTTP cache, security rule phases (WAF, rate limiting, bot
  signals, access control), secure tunnels with an outbound-only connector;
- config distribution by HTTP long-poll, node enrollment with join tokens
  and per-node tokens, staged rollouts with health gates and change-size
  guards, config signatures, fail static and last-known-good restarts, and
  traffic analytics.

The control plane is a single process with an in-memory store saved to a
JSON file; high availability and other storage engines are on the roadmap
([docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) §5, §8 and §11).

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
host. Edges enroll with a single-use join token, then authenticate with
their own node token, which they rotate; configs are signed and edges
verify them. Everything below runs on one machine on the same loopback
ports as `platform dev`, so stop that first:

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
  -signing-key-file signing-key -dev-ca \
  -edge-addr 127.0.0.1 -platform-zone platform.test \
  -nameserver ns1.platform.test=127.0.0.1 -nameserver ns2.platform.test=127.0.0.1 &
CONTROL=$!
```

Create a join token and start an edge with it. The edge saves its node
identity in its state directory and reuses it at the next start (the
join token is single-use: once the identity is saved, `-join-token-file`
is no longer read and the file may be deleted). The `-admin` listener
serves `/status` and `/debug/*`; on a non-loopback address the edge
refuses to start without `-admin-token-file`:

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
then 10%, 50% and 100% of the edges, baking 2 minutes at each stage; see
`-rollout-lane`). At a first start, or at a restart without the saved
rollout state (`-rollout-state-file`, by default next to the store), the
control plane waits one report round (`-rollout-seed-wait`, 30s) to learn
which revision the edges run. When they run none of this store's
revisions, as here, it cannot tell which revision is safe, so it holds
every edge on what it runs (nothing, for a new edge) and logs
`rollout: SEED HOLD`. An operator approves the latest revision once; it
then reaches every edge at once:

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
one). To try changes without waiting, add `-rollout-lane immediate` to the
`platform control` command: every revision then reaches every edge within
seconds, there is no seed hold, and the quick start's API calls, `dig`
and plain-HTTP `curl` work unchanged against these two processes.

Stop both processes with `kill $EDGE $CONTROL`. The control plane's state
stays in `cp/`, the edge's (its node identity and, once a revision has run
for a minute without faults, its last-known-good config) in `edge-a/`.

## Commands

`platform help <command>` lists a command's flags. Every command takes
`-log-level`; logs are text on stderr. Exit codes: 0 success, 1 failure,
2 usage error. Secrets (tokens, keys) are only read from `*-file` flags.

| Command | What it does |
|---------|--------------|
| `platform dev` | the control plane and one edge in one process, for local use (state in `.platform-dev/`) |
| `platform control` | the control plane: REST API, config distribution, enrollment, certificates, rollouts |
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
  archtest/            the architecture's import rules, as tests
docs/                  architecture, decisions, research
```

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): how it works: the planes,
  packages and their import rules, the data model, flows, the API, limits.
- [docs/DECISIONS.md](docs/DECISIONS.md): the decision log (D1-D10).
- [docs/research/](docs/research/): the capability map with its contracts,
  opportunities and research notes behind the roadmap.
