# Modern defenses: post-quantum cryptography and current attacks

Research note, 2026-12-13 (wave W3). This note is research only. Nothing in
the product changed: every experiment ran as a scratch test under
`go test -overlay` in the scratchpad, with `GOTOOLCHAIN=local` (go1.24.7).

Confidence labels:
- **confirmed**: read in the code, or reproduced by an experiment, or read on the primary source.
- **likely**: from a search result summary or a secondary source.
- **unconfirmed**: we could not check it.

External claims carry a source and a date in section 7.

## 1. The question and the short answer

> **Update (2026-12-14): the platform now builds with Go 1.27.5**
> (`go.mod`: `go 1.27.5`; package toolchain, gap G-1). The text below is
> the research as of 2026-12-13, on go1.24.7. What changed, measured under
> go1.27.5 with scratch tests (confirmed):
> - `ConnectionState.CurveID` and `crypto/mldsa` are available.
> - The visitor listener accepts X25519MLKEM768, SecP256r1MLKEM768 and
>   SecP384r1MLKEM1024 (`tlssecpmlkem`, Go 1.26), and X25519, P-256,
>   P-384 and P-521. A default Go client offers all three hybrids, sends
>   X25519MLKEM768 and P-384 key shares, and negotiates X25519MLKEM768
>   with the visitor listener and with origins. Without a hybrid, a Go
>   1.27 client now prefers P-384 over X25519 (`tlsdemote256ecc`, set by
>   the toolchain, not by the `go` line). Visitors are not affected: the
>   edge takes the client's key share (TLS 1.3) or first group (TLS 1.2),
>   and `openssl s_client` gets X25519 in both. The cost falls on the
>   edge's own outbound handshakes (origins, health probes, control link,
>   ACME): against an OpenSSL 3.0 origin they use P-384, at 1.55-1.73 ms
>   of client CPU per handshake against 0.71-0.72 ms with X25519
>   (`tlsdemote256ecc=0`), and an origin limited to X25519 and P-256
>   costs a HelloRetryRequest in TLS 1.3. Kept as the default for now; an
>   explicit outbound curve list belongs to pq-kex.
> - `GODEBUG=tlsmlkem=0` still removes every hybrid silently: G-5 stays
>   open until pq-kex lands.
> - govulncheck found 10 vulnerabilities the code reaches in
>   `golang.org/x/net` v0.48.0 and `golang.org/x/text` v0.32.0 (HTTP/2,
>   IDNA); `x/net` moved to v0.64.0 (which raises `x/text` to v0.44.0)
>   and none remain. `make vuln` runs it.

The question: *"Can we add quantum encryption or new ways we can defend
against cyberattacks in this new day and age?"*

### "Quantum encryption" is two different things

1. **Quantum key distribution (QKD).** QKD sends keys as photons. It needs
   dedicated optical hardware at both ends, a fibre or free-space link
   between them, and trusted relay nodes for distances beyond about 100 km.
   Software cannot provide it. A Go program on a normal server cannot do
   QKD, and the platform cannot add it with a code change. The NSA (2020),
   the UK NCSC, and a joint paper of the French, German, Dutch and Swedish
   agencies (2024-01-26) all advise against QKD for most uses. Their reasons:
   - it does not authenticate the sender;
   - it needs special equipment;
   - it is costly;
   - it brings insider risk at the relays;
   - it is easy to deny service.

   They recommend post-quantum cryptography instead [Q1-Q3].
2. **Post-quantum cryptography (PQC).** PQC is new public-key mathematics
   that runs on ordinary computers and resists the known quantum attacks.
   NIST standardised ML-KEM (FIPS 203, key exchange) and ML-DSA (FIPS 204,
   signatures) on 2024-08-13 [P1]. PQC is a software change. This note is
   about PQC.

A quantum computer threatens two things:
- **Key exchange (confidentiality).** An attacker can record encrypted
  traffic today and decrypt it once a large enough quantum computer exists.
  This is "harvest now, decrypt later". It matters now for any secret that
  must stay secret for years.
- **Signatures (authenticity).** Once such a machine exists, an attacker can
  forge with a public key. This cannot be done in advance, but trust anchors
  are deployed years ahead, so they need a migration path in good time.

Symmetric cryptography (AES, HMAC-SHA256, SHA-256) with 256-bit keys is not
the problem.

No one has such a machine today. The published estimates keep falling, from
"under 1 million noisy qubits for RSA-2048" (2025-05-21) to "under 500,000
physical qubits for 256-bit elliptic curves" (2026-03-30) [T1, T2], both
likely. Governments set migration deadlines of 2030 to 2035 [G1-G3].

### What the platform already does today

The platform already uses a post-quantum hybrid key exchange,
**X25519MLKEM768**, on every TLS connection where the peer supports it.
That is true even though no code asks for it: Go 1.24 offers and prefers it
by default, and the code never overrides the default (no `CurvePreferences`
anywhere outside tests; `go.mod:3` is `go 1.24.0`). We proved it with
scratch tests against the real code (confirmed):

| Path | Code | Result |
|---|---|---|
| Visitor -> edge HTTPS | `internal/edge/run.go:100-104`, `internal/edge/proxy/view.go:238-251` | PQ-only client served over TLS 1.3. A default Go client reads 2248 handshake bytes, against 1160 for X25519 only; the 1088-byte gap is the ML-KEM ciphertext. |
| Edge -> origin | `internal/edge/proxy/runtime.go:296-326` | Edge offers `[X25519MLKEM768 X25519 P256 P384 P521]`; a PQ-only origin served it. |
| Edge -> control plane | `internal/configsync/httpsource.go:150-165`, `internal/configsync/enroll.go:242`, `cmd/platform/cmd_edge.go:215-231` | Negotiated with a PQ-only server, HTTP/2 included. |
| Control-plane server | `cmd/platform/cmd_control.go:433-447`, `internal/assemble/control.go:454-456` | A PQ-only client handshakes. |
| Connector <-> tunnel listener | `internal/edge/tunnel/registry.go:192-213`, `internal/connector/connector.go:385-397` | Both directions; the real connector served traffic over a PQ-only listener. |
| ACME client | `internal/certs/acme.go:160-176` | Negotiated with a PQ-only server. |
| Health probes, connector local origin | `internal/edge/health/probe.go:83-104`, `internal/connector/connector.go:155-163` | Same defaults; by reading the code (likely). |

Negative controls show the tests can fail. A PQ-only client capped at TLS
1.2 fails, because the hybrid exists only in TLS 1.3.

### What is missing

- **Nobody can see it.** Nothing measures which key exchange a connection
  used. Go 1.24 cannot even report it (`ConnectionState.CurveID` arrived in
  Go 1.25).
- **It can be switched off silently.** Starting the binary with
  `GODEBUG=tlsmlkem=0` removes the hybrid from every endpoint. Go 1.24 FIPS
  mode (`GODEBUG=fips140=on`) does the same, and also drops X25519. In both
  cases everything keeps working on classical cryptography, with no log, no
  metric and no alarm (confirmed by experiment).
- **Some traffic is always classical.** TLS 1.2 visitors, the roughly 87-90%
  of origins that do not support the hybrid [D3], and every peer that
  chooses X25519 or P-256 get classical key exchange. `ssl_mode` `off` and
  `flexible` send origin traffic in plaintext. The edge admin listener is
  plain HTTP (`internal/edge/run.go:108-111`).
- **All authentication is classical.** This covers:
  - Ed25519 config signatures (`internal/edgeconfig/sign.go:13-105`);
  - ECDSA P-256 certificates, with a 10-year dev CA (`internal/certs/devca.go:17-19`);
  - RS256, ES256 and EdDSA access JWTs (`internal/edge/security/access/jwt.go:28-56`).

  No toolchain available to the platform has ML-DSA before Go 1.27.
- **The toolchain is out of support.** go1.24.7 has been unsupported since
  Go 1.26 shipped (2026-02-10). It is also behind the last 1.24 security
  releases [V1, V2].

### What we will add

- **Wave 1** (standard library only; starts when the current workflow lands):
  - **PQ measurement on every TLS path**: a counter per path and group, a
    start-up self-test that turns a silent downgrade into an alarm, and
    opt-in `require` modes at the handshake (not at the HTTP layer) for the
    platform's own links: edge to control, control server, tunnel, connector.
  - **Five non-quantum defenses** that address today's measured
    weaknesses:
    - connection and stream limits;
    - DNS response rate limiting;
    - scoped admin tokens with an audit log;
    - origin hygiene;
    - an algorithm-typed signature trust set that can later carry ML-DSA
      safely.
- **Wave 2** (needs a decision or is larger):
  - a supported Go toolchain;
  - hybrid Ed25519 + ML-DSA config signatures;
  - per-zone and per-pool PQ policy;
  - secret rotation;
  - capability gating for mixed-version fleets (built 2026-12-23 in
    another form, §4.7).
- **Wave 3** (research): ECH, DNSSEC, snapshot confidentiality and PQ
  certificates for visitors.

Most attacks the platform will face in 2027 are not quantum attacks: DDoS,
protocol abuse, stolen credentials and supply chain. So most of wave 1 is not
about quantum computers.

## 2. Threat landscape 2024-2026

### 2.1 Quantum computing and PQC adoption

- **Cost estimates fell.** RSA-2048 in under a week with under 1M noisy qubits
  (Gidney, 2025-05-21) [T1]. 256-bit ECDLP with about 1200-1450 logical
  qubits and under 500k physical qubits (Google, 2026-03-30) [T2]. Current
  hardware has about 100-1000 qubits. All likely.
- **Standards are final.** FIPS 203/204/205 were published on 2024-08-13
  [P1], and HQC was selected on 2025-03-11 [P2]. X25519MLKEM768 for TLS is
  RFC 10024 (Aug 2026, likely) [P3], codepoint 4588 (confirmed in
  `/usr/local/go1.24.7/src/crypto/tls/common.go:152`).
- **Deadlines are set.**
  - UK NCSC (2025-03-20): discovery and a plan by 2028, priority migrations by
    2031, everything by 2035 [G1].
  - EU roadmap (June 2025): start by end-2026, high-risk systems by 2030 [G2].
  - NIST IR 8547 final (Oct 2026): quantum-vulnerable public-key algorithms
    deprecated after 2030 and disallowed after 2035 (likely) [G3].
  - CNSA 2.0 asks web servers to prefer ML-KEM-1024 and ML-DSA-87 now and to
    use them exclusively by 2033 (likely) [G4].
- **Clients already use the hybrid.**
  - Chrome made X25519MLKEM768 its default in Chrome 131 [D1].
  - OpenSSL 3.5 (April 2025) offers it by default [D2].
  - Apple's OS 26 releases offer it too (likely) [D4].
  - One large provider reports 73% of human connections were post-quantum by
    2026-12-03, but only about 10-13% of origins (likely) [D3, D5].
- **PQ authentication is not ready for the public web.**
  - Chrome's plan is Merkle Tree Certificates, not ML-DSA X.509 chains
    (2026-02-27, likely) [A1].
  - Let's Encrypt plans MTC staging in late 2026 and production in 2027
    (2026-06-03, confirmed) [A2].
- **Go.**
  - Go 1.24 defaults to X25519MLKEM768.
  - Go 1.25 adds `ConnectionState.CurveID` and allows the hybrid in FIPS mode.
  - Go 1.26 (2026-02-10) adds SecP256r1MLKEM768, SecP384r1MLKEM1024 and
    `crypto/hpke`.
  - Go 1.27 (2026-08-18) adds `crypto/mldsa` and ML-DSA in `crypto/x509` and
    `crypto/tls` (likely) [V2-V4].
  - Local checks confirmed the 1.25.1 and 1.26.11 facts. go1.27 is not
    installed here.
  - `filippo.io/mldsa` v1.0.0 (2026-09-24) needs Go 1.25 and has no
    third-party audit (confirmed from the module zip) [V5].
- **Large ClientHello.** The hybrid ClientHello is 1473 bytes (245 for X25519
  only), so it is sent as two TCP segments. Buggy origins and middleboxes can
  stall on it. Apple ships a fallback switch for this reason (measured;
  likely) [D4].

### 2.2 Protocol attacks on HTTP/2 and HTTP/1.1

| Attack | Date | Status in the platform |
|---|---|---|
| Rapid Reset (CVE-2023-39325) | 2023-10-11 [H1] | Go caps handlers at 250 per connection, then sends ENHANCE_YOUR_CALM. In our test, 3000 HEADERS+RST pairs on one connection produced 543 origin requests and no GOAWAY. The cap is per connection, and the platform has no connection cap (confirmed). |
| CONTINUATION flood (CVE-2023-45288) | 2024-04 [H2] | Fixed in Go (confirmed). |
| MadeYouReset (CVE-2025-8671) | 2025-08-13 [H3] | Bounded by the same handler cap (likely; no official Go statement found). |
| HPACK "HTTP/2 Bomb" | 2026-06 [H4] | Not affected at our 73 KiB header limit: 61 MB nominal, GOAWAY, +0.3 MB heap (confirmed). |
| HTTP2Crash zero-window stall (VU#885548) | 2026-07-16 [H5] | Memory bounded, but handlers are never released. 1000 stalled streams over 4 connections still held their goroutines after 45 s. A per-stream write deadline freed all of them (confirmed). |
| HTTP/1.1 desync, "HTTP/1.1 must die" | 2025-08 [H6] | Go re-serialises requests; exposure unconfirmed. |
| HTTP/3 QPACK "Header Accordions" | 2026-10-20 [H7] | Not applicable: the platform has no HTTP/3. |

### 2.3 Volumetric DDoS

- **Record size.** A 31.4 Tbps UDP flood lasted 35 s (Nov 2025), and an HTTP
  campaign reached 205 M requests/s (Dec 2025) [N1]. Most hyper-volumetric
  attacks last under a minute and are mitigated automatically (likely).
- **Short and small attacks.** In Q3 2026, 96% of attacks ended within 10
  minutes and 98% were under 1 Gbps [N2] (likely).
- **DNS floods** rose from 25.7% to 40.0% of network-layer attacks between
  Q1 and Q2 2026 [N3] (likely).
- **Botnets.** US authorities disrupted IoT botnets behind such attacks on
  2026-03-19 [N4] (likely).
- **Limits of software.** No software change absorbs terabits. That needs
  upstream capacity or a scrubbing service. Software can make each edge fail
  gracefully and stop it from becoming a reflector.

### 2.4 DNS

- Our measurement: a 44-byte query returned 1174 bytes (26.7x). 5000 queries
  from one source got 4906 answers, which is 26.2x the bytes. There is no
  rate limit, and a client COOKIE gets no server cookie back (confirmed).
- KeyTrap (CVE-2023-50387, 2024-02-13) shows that DNSSEC validation work must
  be bounded [S1]. The platform does not sign zones, so this matters only
  when DNSSEC is added.

### 2.5 Bots, credentials and supply chain

- **Credential stuffing** was a median 19% of daily SSO login attempts
  (Verizon 2025 DBIR) [B1] (likely).
- **TLS fingerprints can be copied.** Impersonation libraries (curl_cffi,
  uTLS) reproduce Chrome's JA4 fingerprint, so JA4 is a signal, not an
  identity [B2] (likely).
- **Web Bot Auth** (signed agents) is an IETF draft at -01 (Oct 2026) [B3]
  (likely).
- **Supply chain.** The polyfill.io supply-chain attack hit more than 100k
  sites in June 2024 [B4]. PCI DSS 4.0 script-integrity rules have been
  mandatory since 2025-03-31 [B5] (likely).
- **Single-token admin access.** A single leaked admin token gives full
  control of the platform today (section 3).

## 3. Current posture and gaps

### 3.1 Cryptographic inventory

| Asset | Algorithm today | Code | Quantum exposure |
|---|---|---|---|
| Visitor key exchange | Hybrid preferred; X25519, P-256 accepted; TLS 1.2 default minimum | `internal/edge/run.go:100-104`; `internal/edge/proxy/view.go:238-251` | Harvest-now for TLS 1.2 and non-PQ clients |
| Origin key exchange | Hybrid offered; origin chooses; `ssl_mode full` skips verification | `internal/edge/proxy/runtime.go:316-325` | Classical for most origins; plaintext for `off`/`flexible` |
| Edge -> control | Go defaults; plain HTTP allowed only with `-insecure-plaintext` | `internal/configsync/httpsource.go:40-43,150-196` | Carries every zone's certificate private key (`internal/edgeconfig/config.go:368`) |
| Tunnel | Go defaults | `internal/edge/tunnel/registry.go:192-213`; `internal/connector/connector.go:385-397` | Tunnel secret sent in every hello (`internal/connector/protocol.go:27`), never expires |
| Edge admin listener | Plain HTTP | `internal/edge/run.go:108-111`; `cmd/platform/cmd_edge.go:97-99` | Bearer token in clear today, quantum or not |
| Config signatures | Ed25519; any one trusted signature suffices; none configured means no check | `internal/edgeconfig/sign.go:13-105`; `cmd/platform/cmd_edge.go:133-134` | Forgery once a quantum computer exists |
| Access JWTs | RS256, ES256, EdDSA | `internal/edge/security/access/jwt.go:28-56` | Forgery later |
| Certificates | ECDSA P-256; dev CA 10 years | `internal/certs/keys.go:32-40`; `internal/certs/devca.go:17-19` | Forgery later |
| ACME account key | P-256 or RSA; no rollover | `cmd/platform/cmd_control.go:401-428` | Forgery later |
| Symmetric secrets | 32-byte keys; HMAC-SHA256 | `internal/control/secret.go:17-109`; `internal/compile/policy.go:431-441` | None of note |
| Session tickets | AES-128 (fixed by the standard library) | `internal/edge/proxy/runtime.go:143-219` | Low: TLS 1.3 resumption still runs a fresh hybrid exchange |
| At rest | Not encrypted; files mode 0600 | `internal/store/memory.go:580`; `internal/edge/lkg.go:189` | Not a quantum issue |

### 3.2 Gaps

| Id | Gap | Evidence | Severity |
|---|---|---|---|
| G-1 | Toolchain go1.24.7 out of support; blocks every later PQ step | `go.mod:3,5` | high |
| G-2 | No connection caps, per-IP limits or write-stall timeouts; HTTP/2 stalls pin handlers | `internal/edge/run.go:361-371`; experiment | high |
| G-3 | DNS: no RRL, no cookies; 26x reflection | `internal/edge/dnsserver/server.go:20-27,95-130` | high |
| G-4 | Admin API: static all-powerful tokens, no roles, no audit | `internal/api/api.go:59-75,177-193` | high |
| G-5 | PQ key exchange unmeasured, unenforced, silently removable | section 1; `/usr/local/go1.24.7/src/crypto/tls/common.go:1185-1201` | medium |
| G-6 | Tunnel pre-auth: 64 handshake slots taken before `Accept`; idle TCP blocks connectors | `internal/edge/tunnel/registry.go:91,294-300` | medium |
| G-7 | Origin: unverified TLS by default, spoofable `X-Real-IP`/`True-Client-IP` passed through, handshake errors reported as `origin_unreachable` | `internal/model/zone.go:89`; `internal/edge/proxy/forward.go:262-269,409-424` | medium |
| G-8 | Signatures opt-in at the edge; OR policy cannot carry a safe hybrid; failing LKG ignored silently | `internal/edgeconfig/sign.go:75-105`; `internal/edge/edge.go:575-579` | medium |
| G-9 | Edge admin listener plaintext | `internal/edge/run.go:108-111` | medium |
| G-10 | Long-lived secrets: tunnel secrets never expire; platform secret has no rotation; ACME key no rollover | `internal/model/tunnel.go:32-34`; `internal/control/secret.go:43` | medium |
| G-11 | Old edges silently ignore new snapshot fields and break on new policy fields | `internal/edgeconfig/config.go:8-10,449-466`; `internal/edge/security/view.go:427-462` | medium |
| G-12 | No body cap, no per-origin concurrency cap | `internal/edge/proxy/runtime.go:305-315` | low |
| G-13 | Bot signals spoofable; no JA4 | `internal/edge/security/bot/score.go:7-9` | medium |
| G-14 | No ECH, no DNSSEC, no HSTS option | `internal/edge/proxy/tls.go:18-44`; `internal/model/record.go:25` | low |
| G-15 | Edge -> control TLS never tested (testenv uses plain HTTP) | `internal/testenv/testenv.go:226-232` | medium |

Two corrections to earlier drafts:
- Tenants cannot publish DNSKEY or RRSIG records today
  (`internal/model/record.go:25`).
- Go 1.24's `ClientHelloInfo` lists the client's supported groups but not
  its key shares, so it cannot show what was negotiated.

## 4. The ranked plan

Three design proposals were merged and reviewed. Everything the review
dropped is in section 5. Ranking is by risk removed per unit of work, with
the user's question as a tie-breaker.

| Rank | Id | Package | Wave | Effort |
|---|---|---|---|---|
| 1 | conn-guard | Connection, stream and write-stall limits; tunnel pre-auth; admin TLS | 1 | M-L |
| 2 | pq-kex | PQ key exchange: measurement, self-test, alarms, opt-in handshake `require` | 1 | L |
| 3 | dns-rrl | DNS response rate limiting, cookies, UDP shedding | 1 | M |
| 4 | admin-auth | Scoped, expiring admin tokens and a hash-chained audit log | 1 | L |
| 5 | origin-hygiene | Client-IP headers, origin TLS error codes, per-pool origin CA, `origin_unverified` warning | 1 | M |
| 6 | sig-trust | Algorithm-typed trust set, AND across algorithms, unsigned and LKG alarms | 1 | M |
| 7 | toolchain | Move to a supported Go release | 2 | S-M |
| 8 | cap-gating | Capability gating for new snapshot and policy fields | 2 | M |
| 9 | mldsa-sign | Hybrid Ed25519 + ML-DSA-65 config signatures | 2 | M |
| 10 | pq-policy | Per-zone visitor and per-pool origin key-exchange policy; PQ share | 2 | M |
| 11 | secret-rotation | Tunnel secret grace, platform secret rotation, ACME key rollover | 2 | M |
| 12 | pq-defaults | Release N+1 default flips | 2 | S |
| 13 | two-person | Two-person approval for global changes | 2 | M |
| 14 | origin-load | Request body cap; per-pool in-flight cap | 2 | M |
| 15 | tunnel-v2 | Connector key pairs bound to the TLS exporter | 2 | L |
| 16 | ja4 | JA4 signal and one global top-K | 2 | M |
| 17 | origin-pulls | Authenticated origin pulls with edge-held keys | 2 | L |
| 18 | control-split | Separate control listener for edges | 2 | M |
| 19 | hsts | Per-zone HSTS header option | 2 | S |
| 20 | crypto-report | Offline crypto inventory; dev-CA rotation | 2 | S |
| 21-27 | research | ECH, DNSSEC, snapshot confidentiality, PQ visitor certificates, Web Bot Auth, fleet-wide DDoS, application-security extras | 3 | - |

### Execution order for wave 1

- Wave 1 starts after the W2 workflow lands. W2 currently has uncommitted
  edits in `internal/edgeconfig/config.go` and `internal/policy/catalog.go`.
- **Batch 1:** conn-guard, dns-rrl, admin-auth, origin-hygiene.
- **Batch 2:** pq-kex and sig-trust.
  - pq-kex follows conn-guard, because both touch `internal/edge/run.go` and
    `internal/edge/tunnel/registry.go`.
  - pq-kex also follows origin-hygiene, because both touch
    `internal/edge/proxy/runtime.go`.
- **Shared files.** Edits to these must be additive and made after
  re-reading the file:
  - `internal/edge/edge.go` (Options), `metrics.go`, `report.go`;
  - `cmd/platform/cmd_edge.go`, `cmd_control.go`;
  - `internal/assemble/edge.go`, `control.go`;
  - `internal/archtest/archtest_test.go`.

  Each brief names the files it may touch.
- Each wave-1 package has a self-contained implementation brief, kept outside the repository.

### 4.1 conn-guard (wave 1)

Status 2026-12-14: implemented (commit 8b68af3), with a per-IPv6-/48
share added to the per-key caps (2048 connections, 16 pre-auth slots).
Open: the 256 tunnel pre-auth slots can still be held by about 64 IPv4
sources (or 16 IPv6 /48s) redialling idle connections every 5 s; IPv4
has no aggregate cap.

- **Attack stopped.** Connection exhaustion, slow-read responses, HTTP/2
  zero-window stalls (HTTP2Crash class), per-connection reset abuse
  multiplied by many connections, and tunnel pre-auth slot exhaustion. It
  also stops admin bearer tokens crossing the network in clear.
- **How much.** It bounds what one IP address, or one /64, can hold. The
  global cap keeps the process alive under a distributed flood: it refuses
  new connections instead of running out of memory. It does not absorb
  volumetric attacks.
- **Design.**
  - **Package.** New package `internal/edge/connguard`. A listener wrapper
    counts open connections globally and per client key (IPv4 /32, IPv6 /64).
    - Over the per-IP cap, the connection is closed at Accept.
    - At the global cap, Accept stops and no new connection is admitted.
    - At 90% of the global cap, keep-alives are disabled through a callback
      (`SetKeepAlivesEnabled(false)`) and re-enabled below 80%.
    - The wrapped connection forwards `CloseWrite`, `ReadFrom` and the
      deadline methods.
  - **Response write-idle deadline.** It follows the existing `bodyIdle`
    pattern (`internal/edge/run.go:378-410`). Before each `Write` or `Flush`
    the handler wrapper arms a write deadline of now+d through
    `http.ResponseController`, and it clears the deadline after the call.
    - A stream that waits between events (SSE, long poll) has no deadline
      armed, so it is never cut.
    - A client that stops reading fails the blocked write after d. The
      handler and the origin request are then released.
    - The deadline is never left armed while no write is pending, because
      HTTP/2 resets a stream when its timer fires even with no write in
      progress (`h2_bundle.go:6058-6065`).
  - **HTTP/2 settings.** `http.Server.HTTP2` (Go 1.24):
    - `MaxConcurrentStreams` 100;
    - `SendPingTimeout` 60 s;
    - `PingTimeout` 15 s;
    - `WriteByteTimeout` 30 s;
    - `CountError` feeds a counter.
  - **Tunnel listener.** Accept never blocks on the handshake semaphore.
    - A connection that finds no free pre-auth slot is closed at once.
    - There is a global pre-auth pool (default 256) and a per-IP pre-auth
      limit (4).
    - The pre-auth timeout drops to 5 s.
  - **Edge admin listener.**
    - New `-admin-cert-file`/`-admin-key-file` serve it over TLS.
    - A non-loopback plaintext bind now needs `-admin-insecure-plaintext`.
    - In release N, without that flag, it still starts but raises alarm
      `admin_plaintext` and logs a warning.
- **Config surface.** Edge flags:
  - `-max-conns` (default 32768);
  - `-max-conns-per-ip` (512);
  - `-conn-limit-exempt` (CIDR list);
  - `-response-write-idle-timeout` (60 s; 0 disables);
  - `-http2-max-streams` (100);
  - `-tunnel-preauth-max` (256);
  - `-tunnel-preauth-per-ip` (4).

  The global cap is a fixed number, not derived from `RLIMIT_NOFILE`: Go
  raises the soft limit to the hard limit at start, so a derived cap caps
  nothing.
- **Failure mode.**
  - Users behind a large NAT share one key. 512 is high, and operators can
    exempt CIDRs.
  - A legitimate client on a very slow link can lose a response that stalls
    one write for 60 s.
  - At the global cap, new visitors are refused, which is the intended
    behaviour.
- **Observability.**
  - Metrics: `edge_conn_refused_total{listener,reason}`, `edge_conns_open`,
    `edge_response_write_timeouts_total`, `edge_http2_errors_total{type}`.
  - Alarm: `conn_limited:<listener>` after one minute at the cap.
- **Tests.**
  - zero-window stall: 4 connections x 100 streams are released after d;
  - slow-read on HTTP/1.1;
  - SSE with a 2d gap survives on h1 and h2;
  - a 64 KiB/s download completes;
  - an idle WebSocket is not cut;
  - the per-IP and global caps;
  - a tunnel pre-auth flood does not block a real connector;
  - a stalled reader in a collapsed cache fill does not stall the other
    waiters;
  - an allocation and latency benchmark of the wrapper.

  Each test fails without the change.

### 4.2 pq-kex (wave 1)

Status 2026-12-15: implemented (commits 349ef27, 7020f4e): the
platform's TLS links measured (8 paths), `require` on the platform's own
links, a start-up self-test.
Open: authentication stays classical; visitors, origins, health probes
and ACME are measured, never enforced; client-side records happen before
the server's signature is checked, so an on-path party can briefly raise
`control_link_classical`; the edge admin listener, DNS and the
connector's local origin are not measured.

- **Attack stopped.**
  - Harvest-now decryption after a silent downgrade: `GODEBUG=tlsmlkem=0`,
    Go 1.24 FIPS mode, or a classical TLS proxy inserted between edge and
    control plane.
  - With `require` on the platform's own links, harvest-now decryption of
    the secrets those links carry: snapshot private keys, node tokens,
    tunnel secrets, admin tokens.
- **How much.**
  - Measurement covers every TLS path.
  - Enforcement covers only links where both ends are the platform's code.
  - Visitors and origins stay "prefer": requiring PQ there would refuse
    real users. Per-zone and per-pool policy is wave 2.
  - Authentication stays classical until mldsa-sign (wave 2).
- **Design.**
  - **Package.** New leaf package `internal/tlskex` (standard library only).
    - Path ids: `visitor`, `tunnel`, `origin`, `probe`, `control_client`,
      `control_server`, `acme`, `connector`.
    - A bounded group label set: `X25519MLKEM768`, `SecP256r1MLKEM768`,
      `SecP384r1MLKEM1024`, `X25519`, `P256`, `P384`, `P521`, `tls12`,
      `other`, `plaintext`, `unknown`.
    - A `Monitor` holding fixed-size counters per path and group, the last
      result per path, and the self-test result.
  - **How the group is observed.**
    - **Go 1.25 and later.** A chained `VerifyConnection` records
      `ConnectionState.CurveID`.
    - **Go 1.24.** A passive ServerHello parser sits under `crypto/tls` on
      the raw connection and reads the selected key share.
      - On the server side it reads the outgoing bytes; on the client side,
        the incoming bytes.
      - It handles HelloRetryRequest.
      - It stops after 16 KiB.
      - It never changes, delays or fails a byte.
      - A parse failure records `unknown`.
      - It is fuzzed, and it was verified 7/7 against `CurveID` in
        experiments.

    The build tags select one mechanism, so each handshake is counted
    exactly once. The parser stays as a test oracle on Go 1.25+.
  - **Self-test.** `SelfTest` runs an in-memory handshake with both sides
    restricted to the hybrid groups. It fails under `tlsmlkem=0` and under
    Go 1.24 FIPS mode.
  - **Require.** `Require(cfg)` sets `CurvePreferences` to the hybrid
    groups and `MinVersion` to TLS 1.3. Enforcement happens at the
    handshake, so a classical peer never gets to send a token.
- **Wiring.**
  - visitor listener: under TLS, inside conn-guard; plus a `tls_kex`
    access-log field;
  - per-zone TLS configs;
  - origin transports: an `http` origin counts as `plaintext`;
  - health probes;
  - tunnel listener: per-tunnel classical alarm;
  - connector, through hooks, so that the connector stays free of platform
    packages;
  - edge -> control client;
  - control server listener;
  - ACME client: the transport is adjusted in the composition root, with no
    change to `internal/certs`.
  - `testenv` gains a TLS control-plane mode, which closes G-15.
- **Config surface.**
  - Flags:
    - `platform edge -control-kex prefer|require`;
    - `platform edge -tunnel-kex prefer|require`;
    - `platform connector -kex prefer|require`;
    - `platform control -kex prefer|require`. This one applies to the whole
      listener, so with `require` old admin tools without the hybrid are
      refused.
  - Default `prefer` everywhere in release N. Flipping internal links to
    `require` is a user decision (section 6).
  - Read-only `GET /api/v1/tls` on the control plane.
  - Metric `edge_tls_handshakes_total{path,group}`.
  - Alarms:
    - `pq_unavailable` (the self-test failed);
    - `control_link_classical`;
    - `control_link_plaintext`;
    - `control_kex_refused`;
    - `tunnel_kex_classical:<tunnel>` (at most 16).
- **Failure mode.**
  - **prefer:** never changes a handshake; only measures and alarms.
  - **require on the edge:** if the self-test fails, or the control plane
    (or a proxy in front of it) cannot do the hybrid, the edge keeps serving
    its last good config and raises alarms. It fails static.
    - A new edge with no last good config does not become ready. This is
      visible in `/readyz`, alarms and logs.
  - **require on the control plane or connector:** if the self-test fails,
    the process exits at start.
  - `-control-kex require` with an `http://` URL is a usage error.
- **Tests.**
  - an e2e test per path, asserting the hybrid group;
  - a subprocess negative control with `GODEBUG=tlsmlkem=0` showing the
    alarm and the classical label;
  - `require` refusing a classical peer at the handshake;
  - the edge staying on its last good config when the control link can only
    do classical;
  - parser fuzzing;
  - cross-checks with the go1.25.1 and go1.26.11 toolchains already on the
    machine.

### 4.3 dns-rrl (wave 1)

Status 2026-12-14: implemented (commit 8b68af3); the replay ratio fell
from 26.2 to 0.61. Open: the budgets are per client prefix, not per
victim network (spread over a /16, 26.7x as with RRL off); no coarser
budget; RRL does not protect the link.

- **Attack stopped.** Reflection and amplification through the
  authoritative server (measured 26x), and random-subdomain floods that
  consume CPU.
- **How much.**
  - Responses beyond the rate per client prefix are dropped, or answered
    with a small truncated (TC) reply. Real resolvers then retry over TCP,
    which is never limited.
  - Clients that return a valid server cookie are exempt.
  - It does not stop a flood that saturates the link.
- **Design.**
  - **RRL keys.** Keys use the client prefix (IPv4 /24, IPv6 /56) and the
    response class:
    - positive and NODATA answers: by name and type;
    - NXDOMAIN: by zone apex;
    - referrals: by delegation;
    - errors: by prefix.

    Each prefix also has a total budget of 10x the rate.
  - **Table.** A bounded, sharded table of 65,536 entries, with oldest
    eviction.
  - **Over the limit.** Drop the response. Every *slip*-th one is answered
    with a minimal TC=1 reply instead.
  - **DNS cookies (RFC 7873).** The server cookie is 16 bytes:
    - a 1-byte version;
    - 3 reserved bytes;
    - a 4-byte timestamp;
    - an 8-byte truncated HMAC-SHA256 over the client cookie, the client
      IP and the timestamp.

    The secret is per process and rotates hourly; the previous secret is
    still accepted. The server never sends BADCOOKIE. The format is the
    platform's own; we do not claim RFC 9018 interoperability.
  - **UDP shedding.** A non-blocking semaphore bounds UDP work in flight.
- **Config surface.** Edge flags:
  - `-dns-rrl-rate` (20/s; 0 disables);
  - `-dns-rrl-slip` (2);
  - `-dns-rrl-exempt` (CIDRs, at most 1000);
  - `-dns-cookies` (true);
  - `-dns-udp-inflight` (4096).
- **Failure mode.**
  - A large resolver behind one /24 can be slowed: it is pushed to TCP and
    never blackholed.
  - Exempt lists fix known resolvers.
- **Observability.**
  - Metrics: `edge_dns_rrl_dropped_total`, `edge_dns_rrl_slipped_total`,
    `edge_dns_cookies_total{result}`, `edge_dns_udp_shed_total`.
  - Alarm: `dns_rrl_active` after one minute.
- **Tests.**
  - replay the 5000-query burst: the bytes ratio must be at most 1.5 (it is
    26.2 today);
  - TCP is unaffected;
  - a cookie client is exempt;
  - the slip ratio;
  - the table bound and eviction;
  - secret rotation.

### 4.4 admin-auth (wave 1)

Status 2026-12-14: implemented (commit e3b35a2); rotation never replaces
an unarchived `.1` (a full log refuses changes instead). Open: a
zone-scoped editor can name global lists and pools in its rules and
routes and so probe their existence and membership; a stolen admin
token is not contained (two-person, wave 2); the chain is unkeyed; no
metric or alarm for `audit_unavailable`.

- **Attack stopped.**
  - A leaked token no longer means total control: a token can be scoped to
    some zones or to read-only.
  - Tokens expire.
  - An abuse leaves a tamper-evident trail.
- **How much.**
  - It limits the blast radius and adds detection.
  - It does not stop a stolen admin-role token. Two-person approval is wave
    2.
- **Design.**
  - **Token file v2.** One JSON object per line:
    `{name, sha256, role, zones, expires}`.
    - A legacy line holding only the token works as role `admin`. Legacy
      tokens under 32 characters get a warning.
    - The files are reloaded when their mtime changes. The process handles
      only SIGINT and SIGTERM today (`cmd/platform/main.go:73`), so there is
      no SIGHUP.
    - `platform token new` prints a token and its file line.
  - **Roles and permissions.** The roles are `viewer`, `editor`,
    `operator`, `approver` and `admin`. They map to the permissions `read`,
    `zone_write`, `global_write`, `fleet` and `rollout`.
    - Every route is mapped in one table.
    - A test enumerates every registered route.
    - An unmapped route requires `admin`.
    - Zone-scoped tokens reach only their own `/zones/{id}/...`, and a
      filtered zone list.
  - **Audit log.** A hash-chained JSONL file, with fsync per entry.
    - An intent entry is written before every mutating request. If it
      cannot be written, the request fails with 503 and nothing changes.
    - An outcome entry is written after.
    - Authentication failures are recorded at a bounded rate.
    - Enroll and rotate calls are recorded.
    - `platform audit verify` checks the chain.
- **Config surface.**
  - `-admin-token-file` accepts v2 lines;
  - `-audit-log` (default: next to `-store-file`);
  - `-audit-log-max-bytes` (256 MiB, then the file rotates once).
- **Failure mode.**
  - Audit disk full or broken: writes stop (503); reads continue.
  - A malformed token file at reload keeps the previous token set and logs
    an error.
- **Tests.**
  - permission table completeness;
  - a zone-scoped token denied on other zones and on global routes;
  - expiry;
  - reload;
  - chain tamper detection;
  - 503 on an unwritable log;
  - legacy file compatibility.

### 4.5 origin-hygiene (wave 1)

Status 2026-12-14: implemented (commit e3bba48). Open: an old edge does
not ignore `origin_ca_pem`, as the design below assumed; it rejects every
config that carries it (the digest is recomputed from the decoded
struct), so every edge must be upgraded first. Since 2026-12-23 edges
ignore settings they do not know (DECISIONS D60); that does not help edges
built before it.

- **Attack stopped.**
  - Client-IP spoofing at origins that trust `X-Real-IP` or
    `True-Client-IP`. Today both pass through unchanged.
  - Silent man-in-the-middle under `ssl_mode full`, made visible by a
    warning, with a path to `strict` for private-CA origins.
  - Misdiagnosed origin TLS failures.
- **Design.**
  - **Client-IP headers.** Always overwrite `X-Real-IP` and
    `True-Client-IP` with the socket IP. `X-Edge-Client-IP` stays the
    documented header. There is no XFF knob: the review dropped it.
  - **Error classes.** Classify handshake failures as `origin_tls_invalid`:
    TLS alerts, a `remote error` from `net.OpError`, and
    `tls.RecordHeaderError`. Only dial errors stay `origin_unreachable`.
  - **Per-pool origin CA bundle.** A pool can carry `origin_ca_pem`: 1-20
    certificates, at most 64 KiB, checked at save. It is compiled into the
    snapshot, and the transport cache key includes the CA id. An old edge
    that ignores the field fails closed (502 on `strict`), never open.
  - **`origin_unverified` warning.** The config status reports zones on
    `ssl_mode full` with a `ConfigStatus` warning.
- **Config surface.**
  - The pool field `origin_ca_pem`.
  - No new flags.
  - `strict` by default for new zones is a user decision (section 6).
- **Failure mode.**
  - Origins that relied on a visitor-supplied `X-Real-IP` see the real
    client IP instead. That is the intent.
  - A bad CA bundle is rejected at save.
- **Tests.**
  - header overwrite, including invalid values;
  - error classification with a group-mismatch origin;
  - a private-CA origin passing `strict` with the bundle and failing without
    it;
  - the warning appears and disappears.

### 4.6 sig-trust (wave 1)

Status 2026-12-15: implemented (commits 349ef27, 4b07790) for Ed25519,
with the AND policy and namespaced key IDs ready for ML-DSA-65 (wave 2).
Open: unsigned configs are still accepted (`unsigned_config` only
warns); a last-known-good file whose digest does not match raises no
`lkg_untrusted`; trust files are read only at start, so a trust set
tightened before the control plane signs takes restarted edges offline
(the `check-config` preflight guards it).

Status 2026-12-20: trusting a key is split from requiring its algorithm
(`-require-sig-alg`, ed25519 by default; AND across required algorithms
only; alarms `sig_alg_unsigned:<alg>`, `sig_alg_requirable:<alg>`;
DECISIONS D35), a damaged last-known-good file raises `lkg_corrupt`
(D36), and `unsigned_config` shows whenever the control plane has no
signing keys (work-in-progress commit 4cd917f plus uncommitted fixes).
Open: unsigned configs are still accepted, trust settings are read only
at start, and the control plane cannot sign with ML-DSA yet.

Status 2026-12-20: step B is implemented (uncommitted, on top of
f6c1aba): the control plane can sign with ML-DSA-65 next to Ed25519 and
edges can trust and then require `mldsa65` (see 4.7, DECISIONS D42).
Open: unsigned configs are still accepted and trust settings are read
only at start.

Status 2026-12-24: an edge with trusted keys checks the digest and the
signatures of what its control URL answers before it decodes it
(DECISIONS D61; after d7ab43e). Before, 12 KB that nobody signed could
make it use 3 GB; now such an answer takes it to about 30 MB. Response
headers and HTTP/2 frames on the control link have limits of their own.
An unsigned answer no longer halts a rollout that has not reached the edge.
Open: unsigned configs are still accepted, and an edge without trusted
keys decodes whatever it is sent; config files are decoded first; a host
in the control plane's place can still halt a rollout that has reached the
edge, and keep a CPU busy; the health feed is not signed; trust settings
are read only at start.

- **Attack stopped.**
  - Two attacks prepared for the future: stripping an ML-DSA signature
    while Ed25519 is still trusted, and key-id confusion between
    algorithms.
  - Two attacks possible today:
    - an edge running without `-trusted-key-file` accepts any config from
      whoever controls its control link, with only a log line;
    - an edge whose last good config fails verification boots empty with no
      signal.
- **Design.**
  - **Trust set.** `edgeconfig.Keys` becomes a map of typed keys
    `{Alg, Pub}`, and `NewKeys(ed25519...)` keeps working.
    - A verifier registry maps each algorithm to its verify function.
    - **AND across algorithms, OR within one.** Each configured algorithm
      must have at least one valid signature from a trusted key. A test-only
      second algorithm proves the rule now. ML-DSA plugs in after the
      toolchain move.
    - Key ids of new algorithms are SHA-256(alg || 0x00 || pub). Ed25519
      ids stay as they are.
    - An unknown algorithm in a trust file is a start-up error.
  - **Control plane.** Its own pre-publish verify uses the same policy.
  - **Alarms and warnings.**
    - Edge alarm `unsigned_config`, set when an edge syncs from a control
      plane without trusted keys.
    - Control `ConfigStatus` warning when it publishes unsigned.
    - Edge alarm `lkg_untrusted`, instead of silently ignoring a last good
      config that fails verification.
  - **Old edges keep working.** They already skip signatures with unknown
    key ids (`internal/edgeconfig/sign.go:84-91`), so adding a second
    signature does not break them.
- **Failure mode.**
  - A misconfigured trust set fails at start, not at the first config.
  - Rule for operators: dual-sign first, then trust the new key.
- **Tests.**
  - signature stripping is refused when two algorithms are trusted;
  - an old-format signature is accepted by the new verifier, and a new
    signature is ignored by a frozen copy of the old verifier (a fixture);
  - an unknown algorithm is refused at start;
  - both alarms appear.

### 4.7 Wave 2 packages

- **toolchain.**
  - Move `go.mod` to a supported release. Recommended: go1.27.5 (2026-12-04),
    which brings `crypto/mldsa`. Alternative: go1.26.12.
  - The lead edits `go.mod`; engineers never do.
  - Ship a table of GODEBUG default changes.
  - Add a `make vuln` target.
  - Report the toolchain version only in authenticated status.
  - After this move, `internal/tlskex` switches to `CurveID` by itself.
- **cap-gating.** Old edges ignore unknown snapshot fields
  (`internal/edgeconfig/config.go:449-466`). They also drop a whole policy
  phase when a rule names an unknown field
  (`internal/edge/security/view.go:427-462`). The fix:
  - emit schema 2 with `Requires: [...]` only when a config uses a gated
    feature. Old edges reject it visibly with the existing schema guard;
  - edges report `Status.Features`, bounded in the Hub;
  - the API answers 409 on save when a live edge lacks a feature;
  - incapable edges are taken out of rollout stages with an alarm. Halting
    the fleet is not acceptable.
  - Status 2026-12-23: implemented in another form (DECISIONS D60). The
    design above rested on a wrong fact: edges did not ignore unknown
    fields, they rejected the whole config. Now an edge accepts a config
    whose digest matches the received bytes, ignores the settings it does
    not know and reports them (`ignored_settings`). A setting that is not
    safe to ignore is named per zone (`Zone.Requires`), and an edge that
    lacks it refuses one service of that zone only (`unmet_requirements`):
    the zone's DNS queries with REFUSED if the name starts with `dns:`, its
    HTTP requests with 503 `edge_too_old` for any other name. A higher schema is only for settings that
    belong to no zone. Tests ask for one of these decisions for every new
    field and every new value.
  - Not built, on purpose: a config-wide `Requires`, `Status.Features`, the
    409 on save, and taking edges out of rollout stages. An edge that
    refuses a config still halts the rollout, and the config status names
    it. D60 has the reasons.
  - Open: edges older than this have to be upgraded once, before the first
    control plane that sends a new field.
- **mldsa-sign (step B of sig-trust).**
  - Ed25519 + ML-DSA-65 signatures through the standard library
    `crypto/mldsa`.
  - Ordering: dual-sign everywhere first, then add the ML-DSA trust, which
    the AND rule then enforces.
  - A `check-config` preflight and the `lkg_untrusted` alarm cover restarts.
  - Test against known-answer vectors.
  - Status 2026-12-20: implemented (uncommitted, on top of f6c1aba) with
    Go 1.27.5's `crypto/mldsa`, no new dependency: `platform keygen -alg
    mldsa65`, dual signing, trust, then `-require-sig-alg mldsa65` after
    `check-config`; a subset of NIST ACVP vectors; replay R8d rehearses
    the migration (DECISIONS D42). Open: no KMS or HSM signer; config
    authenticity is post-quantum only on edges that require `mldsa65`.
- **pq-policy.**
  - Zone `visitor_kex: prefer|require`; `require` needs `min_tls_version`
    1.3.
  - Pool `origin_kex: prefer|require|classical`. Probes follow the pool, and
    a refusal gets its own error code.
  - Per-zone PQ share in analytics, within the 64 KiB summary budget.
  - A policy signal `tls.kex.pq`, documented as protecting only the
    response: request credentials have already crossed by the time a rule
    runs.
  - Behind cap-gating: `require` needs a decision for edges that do not
    know it (`requires`, DECISIONS D60).
- **secret-rotation.**
  - **Tunnel secrets.** A grace period of at most 7 days, during which both
    digests are compared in constant time.
  - **Platform secret.**
    - `challenge_keys` holds the current and the previous key.
    - The previous key retires only after the revision that introduced the
      new key is stable on all live edges, plus the clearance TTL.
    - Proof-of-work challenges are verified the same way.
    - The cookie format is unchanged.
  - **ACME account key.** Rollover with `AccountKeyRollover`
    (x/crypto `acme/acme.go:318`), tested against Pebble.
  - Status 2026-12-22: implemented, all
    three parts; the rollover is tested against Pebble (DECISIONS D51, D52,
    D54). Open: no emergency rotation, no fast lane for revocations.
- **pq-defaults.** Release N+1 flips, each a user decision:
  - internal links default to `require`;
  - unsigned configs are refused unless `-insecure-accept-unsigned-config`
    is set;
  - a plaintext non-loopback admin listener is refused.
- **two-person.** An opt-in second approval by another principal for global
  changes, recorded per revision.
- **origin-load.**
  - An opt-in request body cap per zone.
  - An opt-in `max_in_flight` per pool.
  - Decide how the rollout gate treats protective 5xx answers, which can
    halt a rollout during an attack.
- **tunnel-v2.**
  - The connector holds a key pair and signs a TLS exporter value, so no
    reusable secret crosses the wire.
  - Snapshots carry public keys only.
  - Migration through `auth=secret_or_key`.
  - A `KeyLogWriter` test proves the wire carries no reusable credential.
  - Status 2026-12-22: implemented with
    Ed25519 or ML-DSA-65 keys and ALPN `platform-tunnel/2` (DECISIONS D53,
    D55). Open: the edge's certificate on that link stays classical.
- **ja4.**
  - Compute JA4 in `GetConfigForClient`, store it per connection, and expose
    it as a gated policy field.
  - Keep one global top-K, not one per zone.
  - Test against the published reference vectors.
- **origin-pulls.**
  - Edge-held client keys through a CSR to the control plane (recommended),
    starting with one platform-wide certificate.
  - Avoid putting client private keys in every snapshot.
- **control-split.** A separate listener for edge traffic, so that the edge
  link can require PQ without affecting admin tools.
- **hsts.** A per-zone `Strict-Transport-Security` option. An old edge that
  ignores it only omits the header.
  - Status 2026-12-22: implemented (0fffb60). An old edge does not ignore
    the field, it rejects every config that carries a policy (DECISIONS
    D50). Since 2026-12-23 `platform control -zone-hsts` is on by default;
    `-zone-hsts=false` keeps the setting from the edges (D60).
- **crypto-report.**
  - `platform control -crypto-report` prints the algorithm inventory.
  - Dev-CA rotation must be make-before-break. Shortening the CA lifetime
    without rotation creates an outage.
  - Status 2026-12-22: the report is implemented, also as `GET /api/v1/crypto` (DECISIONS D58). Open: the dev CA
    has no rotation; the report and a WARN at start only announce its end.

### 4.8 Wave 3: research only

- **ECH.** Needs:
  - a toolchain with `GetEncryptedClientHelloKeys`;
  - HTTPS/SVCB records, which the model lacks (`internal/model/record.go:25`);
  - TLS 1.3 minimum on ECH zones.

  Clients do not fall back after a bad ECH config, so mistakes become
  outages, and a small platform gives a small anonymity set.
- **DNSSEC online signing** with algorithm 13 and compact denial (RFC 9824),
  with KeyTrap-style work bounds.
- **Snapshot confidentiality.** Encrypt each snapshot to the edge's own key:
  - per-edge HPKE envelopes (Go 1.26 `crypto/hpke`);
  - keyless TLS, or a KMS-held key-encryption key.

  On-host encryption with the key on the same host adds nothing.
- **PQ certificates for visitors.** Follow Merkle Tree Certificates and
  ML-DSA in TLS. Watch Let's Encrypt and Chrome during 2027. ML-DSA for
  access JWTs waits for JOSE identifiers.
- **Web Bot Auth.** Revisit at IETF last call.
- **Fleet-wide DDoS.** Global rate limits, and a runbook for upstream
  scrubbing.
- **Application-security extras.** Leaked-credential checks,
  OpenAPI schema validation, script integrity and CSP monitoring, broader
  WAF coverage, geo and ASN data (needs a licensed data source).
- **CNSA 2.0.** An opt-in pure ML-KEM-1024 on internal links, after the
  toolchain move.

## 5. What we will not do, and why

| Item | Why not |
|---|---|
| Quantum key distribution | Needs optical hardware and dedicated links; software cannot do it; security agencies advise PQC instead [Q1-Q3]. |
| Quantum random number generators | `crypto/rand` from the OS is already sufficient; a QRNG adds hardware, not security. |
| ML-DSA certificates for visitors now | Browsers do not accept them; the web is heading to Merkle Tree Certificates [A1, A2]. |
| circl or `filippo.io/mldsa` now | New dependencies, against D1. The standard library has ML-DSA from Go 1.27. `filippo.io/mldsa` needs Go 1.25 and has no audit. It is only a fallback if the toolchain move is blocked (decision 11). |
| Automatic fallback to classical on failure | It turns a downgrade attack into normal behaviour. |
| `require` PQ for visitors by default | It would refuse many real clients today (TLS 1.2, older OSes). |
| PQ "require" in an HTTP handler or a policy rule, presented as protecting tokens | The request and its bearer token have already crossed the classical session. It protects only the response. |
| Encrypting files at rest with a key on the same host | An attacker who reads the files reads the key. Research a separate key holder instead (wave 3). |
| "Absorbing Tbps attacks" in software | Needs network capacity upstream. |
| HTTP/3 | New attack surface (QPACK flaws, 2026) for no current need. |
| AES-256 session tickets | Fixed by the standard library; TLS 1.3 resumption already runs a fresh hybrid exchange. |
| JA4-bound clearance cookies; a cookie v2 with a key-id byte | Impersonation libraries reproduce Chrome's JA4. Old edges reject any cookie version except 1 (`internal/edge/security/bot/challenge.go:243`). Rotation works without a format change. |
| Origin pulls with one platform-wide key in every snapshot | Adds a private key per snapshot and per last good config, and does not separate tenants. |
| PQ DNSSEC, composite signatures | No standard algorithm number or resolver support yet. |
| Measuring PQ by handshake byte counts, or from `ClientHelloInfo` alone | Byte counts are guesses. `ClientHelloInfo` shows what the client offers, not what was chosen. |
| Go 1.24 FIPS mode | It removes the hybrid and X25519 (confirmed). |
| Connection caps derived from `RLIMIT_NOFILE` | Go raises the soft limit to the hard limit at start, so they cap nothing. |
| Claiming RFC 9018 interoperability for DNS cookies | Our cookie format is our own. |
| A write deadline that is pushed forward but never disarmed | HTTP/2 resets idle streams when it fires; SSE and long polls would break. |
| "Verified on every link" claims | ACME, probes and connector-local paths are measured, not enforced; visitor and origin `require` cannot be enabled for public sites. |
| Crypto inventory or dev-CA shortening presented as migration progress | They are bookkeeping; they do not reduce risk by themselves. |
| A prompt-injection classifier, Privacy Pass, pure ML-KEM visitor groups | Out of scope or premature. |

## 6. Open decisions

| # | Question | Options | Recommendation |
|---|---|---|---|
| 1 | Which Go toolchain? | go1.27.5; go1.26.12; stay on 1.24 | go1.27.5: supported, has `crypto/mldsa`. Decide now; it can run beside wave 1. |
| 2 | When do internal links default to PQ `require`? | after one release of data at >= 99.9% hybrid; keep `prefer`; flip now | After one release of data. |
| 3 | Make config signatures mandatory? | refuse unsigned in N+1 with an explicit override flag; alarm only | Refuse in N+1. |
| 4 | `ssl_mode strict` for new zones? | yes, once per-pool CA bundles ship; keep `full` | Yes, after origin-hygiene. |
| 5 | Capability gating mechanism? | schema 2 + `Requires`; API 409 only; schema bump per feature | Schema 2 + `Requires`, plus the 409. |
|   | Status 2026-12-23, decision 5: decided and built (DECISIONS D60) | none of the three options as written. Measured before: every new non-empty config field made an edge reject the whole config, not only policy fields | Edges ignore a setting they do not know and report it. What is not safe to ignore is required per zone, and an edge without it refuses that zone's HTTP requests (503 `edge_too_old`) or DNS queries (REFUSED) only. A higher schema only for what belongs to no zone. No 409. Each new field or value needs a recorded decision, which tests enforce. Edges built before this still reject the whole config. |
| 6 | Two-person approval? | opt-in; off; on by default | Opt-in. |
| 7 | Edge admin plaintext on non-loopback? | refuse in N+1; warn forever | Refuse in N+1. |
| 8 | Snapshot secret confidentiality? | research per-edge HPKE or keyless; accept the risk | Research (wave 3). |
| 9 | Origin pull key model? | edge-held keys via CSR; keys in snapshots; skip | Edge-held keys. |
| 10 | Separate control listener for edges? | separate listener; SNI split; no | Separate listener. |
| 11 | ML-DSA library if Go 1.27 is blocked? | wait for the standard library; `filippo.io/mldsa` with a D1 exception; circl | Wait for the standard library. Resolved 2026-12-20: the toolchain moved to go1.27.5 and mldsa-sign uses its standard library `crypto/mldsa`; no new dependency (DECISIONS D42). |

## 7. Sources

Dates are publication dates unless marked "accessed". Most external pages
were seen through search summaries, because many hosts were unreachable from
the research session. Those are marked likely.

**Quantum key distribution**
- [Q1] NSA, Post-Quantum Cybersecurity Resources (QKD position), 2020-10-26. https://www.nsa.gov/Cybersecurity/Post-Quantum-Cybersecurity-Resources/ (confirmed)
- [Q2] ANSSI, BSI, NLNCSA, Swedish NCSA, Position paper on QKD, 2024-01-26. https://cyber.gouv.fr/en/publications/jointly-led-international-publications/position-paper-on-quantum-key-distribution/ ; https://aivd.nl/binaries/aivd_nl/documenten/publicaties/2024/01/26/position-paper-on-quantum-key-distribution/ (confirmed)
- [Q3] UK NCSC, Quantum networking technologies (date unconfirmed). https://www.ncsc.gov.uk/whitepaper/quantum-networking-technologies

**Standards**
- [P1] NIST, first three finalized PQC standards, 2024-08-13. https://www.nist.gov/news-events/news/2024/08/nist-releases-first-3-finalized-post-quantum-encryption-standards (likely)
- [P2] NIST selects HQC, 2025-03-11. https://www.nist.gov/news-events/news/2025/03/nist-selects-hqc-fifth-algorithm-post-quantum-encryption (likely)
- [P3] RFC 10024, ECDHE-MLKEM hybrid for TLS 1.3, Aug 2026. https://www.rfc-editor.org/info/rfc10024 (likely)

**Timelines and estimates**
- [G1] UK NCSC, PQC migration timelines, 2025-03-20. https://www.ncsc.gov.uk/guidance/pqc-migration-timelines (confirmed)
- [G2] EU coordinated implementation roadmap, June 2025. https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography (confirmed)
- [G3] NIST IR 8547 (final), Oct 2026. https://www.nist.gov/news-events/news/2026/10/nist-report-provides-guidelines-transition-post-quantum-cryptography ; https://labs.cloudsecurityalliance.org/research/csa-research-note-nist-ir8547-pqc-transition-20261030-csa-st/ (2026-10-30) (likely)
- [G4] CNSA 2.0 FAQ summary. https://postquantum.com/security-pqc/nsa-cnsa-2-0-faq-v2-1-update/ (likely)
- [T1] Gidney, RSA-2048 resource estimate, 2025-05-21. https://arxiv.org/abs/2505.15917 (likely)
- [T2] ECDLP-256 resource estimate, 2026-03-30. https://arxiv.org/abs/2603.28846 (likely)

**Deployment**
- [D1] Google Security Blog, A new path for Kyber on the web, 2024-09-13. https://security.googleblog.com/2024/09/a-new-path-for-kyber-on-web.html (likely)
- [D2] OpenSSL 3.5 notes, 2025-04. https://openssl-library.org/news/openssl-3.5-notes ; https://helpnetsecurity.com/2025/04/09/openssl-3-5-0-released (likely)
- [D3] Radar post-quantum origin support, 2026-02-27. https://developers.cloudflare.com/changelog/post/2026-02-27-radar-pq-key-transparency/ ; https://blog.cloudflare.com/automatic-key-exchange-for-origins/ (likely)
- [D4] Apple, TLS post-quantum support and fallback. https://support.apple.com/en-gb/122756 (likely)
- [D5] Project Quantum Leap, 2026-12-03. https://blog.cloudflare.com/project-quantum-leap/ (likely)
- [A1] Chromium post-quantum authentication roadmap, 2026-02-27. https://blog.google/security/cultivating-a-robust-and-efficient-quantum-safe-https/ ; https://www.chromium.org/Home/chromium-security/post-quantum-auth-roadmap/ (likely)
- [A2] Let's Encrypt, PQ certificates plan, 2026-06-03. https://letsencrypt.org/2026/06/03/pq-certs (confirmed)

**Go**
- [V1] golang-announce, Go 1.24.8 security release, 2025-10-07. https://groups.google.com/g/golang-announce/c/4Emdl2iQ_bI (likely); Go release policy https://go.dev/doc/devel/release#policy
- [V2] Go 1.26 release, 2026-02-10. https://go.dev/blog/go1.26 (confirmed by local toolchain and proxy timestamps)
- [V3] Go 1.27 release notes, 2026-08-18. https://go.dev/doc/go1.27 (likely)
- [V4] Toolchain list: go1.24.13 dated 2026-02-03; go1.27.5 and go1.26.12 dated 2026-12-04. proxy.golang.org, accessed 2026-12-13 (confirmed)
- [V5] `filippo.io/mldsa` v1.0.0, 2026-09-24. proxy.golang.org, accessed 2026-12-13 (confirmed)

**Protocol attacks**
- [H1] GO-2023-2102 (Rapid Reset), 2023-10-11. https://pkg.go.dev/vuln/GO-2023-2102 (confirmed)
- [H2] GO-2024-2687 (CONTINUATION flood), 2024-04. https://pkg.go.dev/vuln/GO-2024-2687 (confirmed)
- [H3] MadeYouReset, 2025-08-13. https://kb.cert.org/vuls/id/767506 ; openwall.com/lists/oss-security/2025/08/13/6 (likely)
- [H4] HTTP/2 Bomb, 2026-06-04. labs.cloudsecurityalliance.org/research/csa-research-note-http2-bomb-ai-discovered-dos-20260604/ (likely)
- [H5] HTTP2Crash, VU#885548, 2026-07-16. seclists.org/oss-sec/2026/q3/157 ; sec.okta.com/articles/2026/08/dos-in-http2-flow-control/ (likely)
- [H6] HTTP/1.1 must die, 2025-08. portswigger.net/research/http1-must-die (likely)
- [H7] QPACK Header Accordions, 2026-10. thehackernews.com/2026/10/new-qpack-flaws-can-crash-http3-servers.html (likely)

**DDoS**
- [N1] DDoS threat report 2025 Q4, 2026-02-05. blog.cloudflare.com/ddos-threat-report-2025-q4/ (likely)
- [N2] DDoS threat report 2026 Q3, Oct 2026. blog.cloudflare.com/ddos-threat-report-2026-q3/ (likely)
- [N3] DDoS threat report 2026 H1, Aug 2026. blog.cloudflare.com/ddos-threat-report-2026-h1/ (likely)
- [N4] Feds disrupt IoT botnets, 2026-03-19. krebsonsecurity.com/2026/03/feds-disrupt-iot-botnets-behind-huge-ddos-attacks/ (likely)

**DNS**
- [S1] KeyTrap, 2024-02-13. https://www.isc.org/blogs/2024-bind-security-release/ ; https://arxiv.org/pdf/2406.03133 (confirmed)

**Bots, credentials, supply chain**
- [B1] Verizon 2025 DBIR, credential stuffing. verizon.com/business/resources/articles/credential-stuffing-attacks-2025-dbir-research/ (likely)
- [B2] curl_cffi impersonation FAQ. curl-cffi.readthedocs.io/en/latest/impersonate/faq.html (likely)
- [B3] Web Bot Auth draft-01, Oct 2026. ietf.org/archive/id/draft-ietf-webbotauth-httpsig-protocol-01.html (likely)
- [B4] polyfill.io supply-chain attack, 2024-06-25. bleepingcomputer.com/news/security/polyfillio-javascript-supply-chain-attack-impacts-over-100K-sites/ (likely)
- [B5] PCI DSS 4.0 requirements 6.4.3 and 11.6.1. report-uri.com/pci-dss (likely)

**Local evidence (confirmed)**
- Go sources under `/usr/local/go1.24.7`, `/usr/local/go1.25.1` and the go1.26.11 toolchain in the module cache.
- Scratch experiments under `scratchpad/w3-research/` (`inv-crypto`, `inv-defense`, `res-pqc`, `arch-*`).
