# Cloudflare assessment

*As of 2026-12-03. This assessment informs our Go platform. Its core design: the control plane (CP) compiles desired state into immutable, versioned snapshots. Edges long-poll for full snapshots, swap them in atomically, keep a last-known-good (LKG) copy on disk, and keep serving when the CP is down. We are inspired by Cloudflare's design; we do not clone the product or reuse its branding.*

---

## 0. Sourcing and confidence

**Access limits.**
- During research, the session's network allowlist blocked fetches to `blog.cloudflare.com`, `developers.cloudflare.com` and several paper hosts.
- The facts below therefore come from:
  - search-engine excerpts of primary pages, some from translated editions of Cloudflare posts;
  - primary repositories mirrored on GitHub;
  - secondary write-ups: ThousandEyes, InfoQ, The Register, ITmedia/@IT, Simon Willison.
- Exact quotes have not been audited.

**No new checks in this pass.**
- The web-search budget ran out before this synthesis.
- Post-mortem URLs for eight single-checked incidents were not captured during research. Those rows are marked "URL not captured".

**Recency gap.**
- Incidents from about March to December 2026 were not surveyed systematically.
- One reported Cloudflare One incident (2026-10-19, 3 h 12 m, Gateway and identity policy evaluation) rests only on an outage tracker. It is excluded (unverified).

| Tag | Meaning |
|---|---|
| [P] | Confirmed against a primary-source excerpt in the fact-check pass |
| [P1] | From a primary-source excerpt in one research pass; not re-checked |
| [CF] | Cloudflare's own figure about itself (vendor-reported, not independently verified) |
| [S] | Secondary sources only |
| (unverified) | Could not be confirmed |
| *Inference* | Our reasoning, not a reported fact |

---

## 1. Summary

### What Cloudflare does well
- **Large attacks are absorbed without human involvement.** A homogeneous anycast fleet handles them automatically:
  - a 7.3 Tbps attack in May 2025 (37.4 TB in 45 s) [CF];
  - 11.5 Tbps (Sept 2025) and 22.2 Tbps attacks, reported mitigated [S].
- **The data plane kept serving while the control plane was lost** (Nov 2023) [P].
- **Control-plane failover after losing a core DC got much faster:** about 6 h in Nov 2023, then 7 min with no human intervention in Mar 2024 [P].
- **Serious performance engineering.**
  - The Rust FL2 proxy cut median response time by about 10 ms [CF].
  - Pingora used about 70% less CPU and 67% less memory than the NGINX-based service it replaced [CF].
- **Strong developer primitives and goodwill:**
  - isolates with near-zero cold start;
  - strongly consistent R2 with no egress fees;
  - outbound-only tunnels;
  - a generous free tier;
  - unusually candid public post-mortems.

### Where it breaks
- **Shared fate.** "Every service runs on every server" [P]. Historically, a config channel reached about 90% of servers within seconds [P]. Together, these let one bad artifact hit the whole fleet (2019, Nov 2025, Dec 2025).
- **Hidden and circular internal dependencies:**
  - Access depended on Workers KV;
  - KV depended on a third-party cloud;
  - core services were pinned to one data centre;
  - R2 admin tooling depended on R2.
- **Complexity for customers:**
  - overlapping rule products and phase semantics;
  - safety features gated by plan;
  - a painful Terraform provider migration;
  - debugging that is hard to see into.

### The key lesson
- By our count, 12 of 17 verified outages from 2019 to Feb 2026 were triggered by one of: configuration, generated or external data, routing policy, or operator or automation actions.
- Only 2 were code deploys (*Inference*; §3.2).
- Cloudflare reached the same conclusion. "Code Orange: Fail Small" (Dec 2025) put progressive, health-mediated rollout of *configuration* at the top of its priorities. It was declared complete on 2026-05-01 [P].

### What this means for us
- Three things are now *parity* with Cloudflare, not an advantage:
  - staged config rollout;
  - LKG ("fail stale");
  - an explicit fail-open or fail-closed choice per dependency.
- Our advantage has to come from what Cloudflare's architecture makes hard:
  - independence from any single infrastructure provider;
  - small, heterogeneous failure domains;
  - guards on how large a change can be;
  - LKG that knows when its data expires;
  - strictly enforced dependency tiers;
  - one policy pipeline that can be analysed.

---

## 2. Architecture

| Area | Decision | Why Cloudflare chose it | Cost / evidence |
|---|---|---|---|
| Fleet model | Global anycast. "Every service runs on every server" in every PoP ([our-network-cloudflare-one](https://blog.cloudflare.com/our-network-cloudflare-one/)) [P]. Separate "core" DCs host logs, analytics and the CP [P1]. | Attack load spreads across the fleet. Capacity is fungible. There is one build to ship. | **Shared fate:** one bad artifact reaches every server (2019, Nov 2025, Dec 2025). BGP, not measured latency, decides which PoP a client reaches (§6). The "477 DCs / 293 locations" detail for the 7.3 Tbps attack is (unverified). |
| L3/L4 | XDP/eBPF DDoS filtering and L4 load balancing (Unimog) run on the serving machines. Plurimog balances between cities. Traffic Manager moves load between DCs; before it existed, engineers withdrew anycast routes by hand [P1]. Capacity is measured in CPU time, not RPS [CF]. | No dedicated load-balancer appliances. Load moves without waiting for BGP to converge. | *Inference:* load is steered only after traffic arrives, which relies on owning a backbone. |
| L7 proxy | FL (about 15 years of NGINX + LuaJIT) is being replaced by **FL2, written in Rust on Oxy**, with a strict module framework ([20-percent-internet-upgrade](https://blog.cloudflare.com/20-percent-internet-upgrade/)) [P]. Pingora is a separate Rust proxy framework (origin-facing, open-sourced 2024) [P]. | Performance, memory safety, one codebase. | **FL2:** about 10 ms lower median response time and about 25% better on third-party CDN tests [CF]. One outlet's "20%" is a misreport. **Pingora (2022):** about 70% less CPU and 67% less memory. Connection reuse went from 87.1% to 99.92% *for one major customer* [CF]. **Two proxies in parallel for years meant two failure modes:** on Nov 18 2025 FL2 panicked while FL1 gave every request bot score 0; on Dec 5 2025 FL1 failed while FL2 was fine [P]. Rust did not prevent logic or fail-policy bugs. |
| Config distribution | **Quicksilver**, a push-replicated KV store that historically kept a full copy on every server. Its 2025 evolution adds two node roles: *replicas* (full dataset) and *proxies* (a persistent cache that evicts unused keys and fetches misses from replicas). Because replicas progress independently, reads can be non-monotonic, so MVCC handling was needed ([Quicksilver v2 part 1](https://blog.cloudflare.com/quicksilver-v2-evolution-of-a-globally-distributed-key-value-store-part-1/)) [CF/P]. | Settings take effect worldwide in seconds. Reads are local, about 500 µs [CF, P1]. | **Scale (mid-2025):** more than 5 B keys; 1.6 TB, growing about 50% a year; more than 3 B key reads/s [CF]. The full-copy model stopped scaling. **Speed was also the failure path:** a new DNS record or security rule reached about 90% of servers within seconds ([Fail Small plan](https://blog.cloudflare.com/fail-small-resilience-plan/)) [P]. That excerpt does not name Quicksilver. |
| Control plane | API, dashboard and analytics were anchored in core DCs, with Flexential PDX-04 as primary in 2023 [P]. | Simpler consistency. | **2023-11-02 power loss:** about 40 h in total. Most of the CP was back at the DR site in about 6 h; analytics was the long tail [P]. Kafka and ClickHouse ran only in PDX-04 [P, from the zh-TW edition of the post and The Stack]. **2024-03-26 repeat:** APIs and dashboard were back in 7 min without human intervention ([Code Orange tested](https://blog.cloudflare.com/major-data-center-power-failure-again-cloudflare-code-orange-tested/)) [P]. Analytics stayed degraded [S]. The cold-start rebuild fell from about 72 h to about 10 h [P]. |
| DNS | Anycast authoritative DNS plus the 1.1.1.1 resolver. A "service topology" config decides where each prefix is announced [P]. | Low latency, and DDoS load is spread out. | 2025-07-14: a dormant error from June 6, triggered by a later topology change, withdrew 1.1.1.1 globally for 62 min [P]. |
| TLS | Universal SSL is free but covers only the apex and first-level subdomains. Deeper names need Advanced Certificate Manager or Total TLS, both paid [P1]. | Certificates by default for millions of zones. | `dev.www.example.com` is not covered on Free [P1]. |
| Rules / WAF | One Rust engine, wirefilter (MIT licence), evaluates Wireshark-style expressions [P]. Rules run in ordered phases. Within a phase, account-level rulesets run before zone-level ones; account-level phases are Enterprise-only. A terminating action (Block, Redirect, challenge) stops evaluation ([phases](https://developers.cloudflare.com/ruleset-engine/about/phases/)) [P]. | One expression language across products. Rust was picked to avoid parser differences that attackers could exploit [CF]. | "A terminating action skips later phases" is *Inference*, not documentation text. An account-level Skip does not affect zone rules [P]. 2019-07-02: a managed rule with a backtracking regex exhausted CPU worldwide [P]. |
| Bot Management | ML scores from 1 to 99, plus heuristics. A *feature file* is regenerated from ClickHouse every 5 min and read by the proxy [P]. The proxy preallocated room for 200 features, with about 60 in normal use [S, from summaries quoting the post; possibly in the primary text (unverified)]. | Model and feature refreshes reach the fleet fast. | Nov 18 2025 outage (§3). Only Enterprise customers can report false positives [P1]. |
| Tunnel + Access | `cloudflared` opens outbound-only connections: 4 long-lived connections to at least 2 distinct DCs [P]. It defaults to QUIC on UDP 7844, retries with exponential backoff (2, 4, … up to 64 s), then falls back to HTTP/2 over TCP [P, cloudflare-docs tunnel troubleshooting page; the run-parameters page gives conflicting defaults]. "Up to 25 replicas per tunnel" is (unverified). Access is an identity-aware proxy. | No inbound ports on the origin. Zero-trust access without a VPN. | Access depended on Workers KV. On 2025-06-12, a third-party storage outage under KV made every Access identity login fail [P]. |
| Tiered cache | Options: **Smart Tiered Cache**, one upper tier per origin chosen by latency (now packaged as "Smart Shield"); **Generic Global**, about 40 upper-tier DCs, Enterprise-only; **Regional Tiered Cache**. Eviction is LRU. Paid **Cache Reserve**, on R2 with 30-day retention, keeps the long tail [P1; Enterprise gating P]. | Shields origins across 300+ PoPs. | The long-tail hit ratio depends on paid or Enterprise settings. Docker Hub was already at 97% and passed 99% after adding Cache Reserve on top of Tiered Cache, cutting about two-thirds of its S3 egress [CF case study]. |
| Developer platform | **Workers:** V8 isolates. **Durable Objects (DO):** one location, single-threaded, soft limit of about 1,000 rps per object (best practices say about 500-1,000 rps for simple operations), 10 GB SQLite per object on Paid [P]. **KV:** eventually consistent [P]. **R2:** strongly consistent, no egress fees [P1]. **Queues.** | Dense multi-tenancy, near-zero cold start, and strong consistency without global consensus. | Limits and consistency are in §4. Bindings and the DO model create lock-in (*Inference*). |
| Analytics | ClickHouse, at 6 M req/s in 2018 [CF]. Data is written at several sampling resolutions, and each query is served from a suitable one ("ABR") [P]. | Interactive queries over very large volumes. | Results are sampled, not exact, and rare events can be missed [P, docs]. The same ClickHouse estate sat upstream of the Nov 18 data-plane outage [P]. |

---

## 3. Reliability

### 3.1 Incident table (2019 to Feb 2026)

| Date (UTC) | Duration | Blast radius | Trigger | Root cause and design factors | Source / confidence |
|---|---|---|---|---|---|
| **2019-07-02** WAF regex | About 27 min, 13:42-14:09. "Global terminate" at 14:07; one Cloudflare post gives 14:09. | All HTTP/HTTPS proxying worldwide; traffic dropped up to 82%. | Config: a managed WAF rule. | A PCRE regex backtracked catastrophically and exhausted CPU on every core serving HTTP. The rule was deployed globally in one go. A CPU-limit protection had reportedly been removed by mistake in a refactor weeks earlier [S: commentary quoting the post; one weaker source disagrees]. The kill switch worked. Remediation: stage rule rollouts like software, keep an emergency global path, and move to an RE2 or Rust regex engine [P]. | [P] [details-of-the-cloudflare-outage-on-july-2-2019](https://blog.cloudflare.com/details-of-the-cloudflare-outage-on-july-2-2019/) |
| **2020-07-17** Backbone | 27 min | About 50% of traffic, in some regions. | Routing config, manual. | A one-line change on an Atlanta router leaked routes into the backbone. Their high local-pref pulled other sites' traffic to Atlanta. No guardrail existed against such "attractor" routes. Remediation: max-prefix limits on backbone sessions and local-pref changes. | [P1], URL not captured |
| **2022-06-21** MCP BGP | 06:27 to about 07:42 (about 75 min); one source has the incident closed about 08:00. | 19 DCs, about 4% of locations, carrying about 50% of HTTP requests [S]. | Routing policy change. | Re-ordered prefix-advertisement policy terms withdrew a critical subset of prefixes [P]. The highest-traffic sites were changed in one step. Engineers lost access to the spines [S]. The Multimog internal load balancer broke [S]. | [P]/[S] [cloudflare-outage-on-june-21-2022](https://blog.cloudflare.com/cloudflare-outage-on-june-21-2022/) |
| **2023-07-20** Workers KV | 10 min | 0.2-0.5% of KV traffic; some customers saw about 20% errors. | Config, pushed by release tooling. | A bug in the *new progressive-release pipeline*, added after an earlier incident, deployed a badly defined config. The safety mechanism itself became the trigger. | [P1], URL not captured |
| **2023-10-04** 1.1.1.1 | 07:00-11:00 | SERVFAIL rate rose by 12% [P]. Gigazine reports a rise from about 3% to about 15% [S]. Concentrated in the largest DCs. | External data input. | The root zone gained a ZONEMD record on Sep 21, and the parser failed on it. Resolvers kept serving the last good root zone until its DNSSEC signatures expired at 07:00 on Oct 4 [P]. Design factors: LKG with no staleness or expiry alarm, and all-or-nothing parsing of an unknown record type. Remediation: test parse-failure paths and re-evaluate root-zone ingestion [P]. A cap on how long cached root data may be used is (unverified). | [P] [1-1-1-1-lookup-failures-on-october-4th-2023](https://blog.cloudflare.com/1-1-1-1-lookup-failures-on-october-4th-2023/) |
| **2023-11-02** PDX-04 | 11:43 Nov 2 to 04:25 Nov 4 (about 40 h). Most of the CP was back at the DR site by 17:57 (about 6 h). | CP and analytics. The data plane kept serving [P, FR/ES editions]. | Facility power. | Power and generator failure at Flexential. Kafka and ClickHouse ran only in PDX-04, yet services in the "HA" cluster depended on them. Losing all of PDX-04 had never been tested. Remediation (Code Orange 1): no CP dependence on any single core DC, and tested DR for every GA product. | [P] [post-mortem-on-cloudflare-control-plane-and-analytics-outage](https://blog.cloudflare.com/post-mortem-on-cloudflare-control-plane-and-analytics-outage/) |
| *2024-03-26* PDX01 (failover worked) | 7 min to CP recovery (14:58-15:05) | Analytics degraded [S]. | Facility power. | Failover ran with no human intervention, attributed to HA configuration databases [S]. | [P] [major-data-center-power-failure-again-cloudflare-code-orange-tested](https://blog.cloudflare.com/major-data-center-power-failure-again-cloudflare-code-orange-tested/) |
| **2025-02-06** R2 | 59 min | 100% of R2 operations, plus dependent services. | Operator action. | A phishing-abuse remediation disabled the whole R2 Gateway service instead of one bucket. The admin tool needed to re-enable it itself depended on R2 (a circular dependency). Remediation: two-party approval and scoped tooling actions. | [P1], URL not captured |
| **2025-03-21** R2 | 21:38-22:45 (67 min) | 100% of writes and about 35% of reads failed. | Operator action: secret rotation. | New credentials were deployed to the default (dev) Worker because `--env` was omitted, and the old credentials were then deleted. The rotation was break-before-make, the tool's default was unsafe, and there was no visibility into which credential was actually in use. | [P1], URL not captured |
| **2025-06-12** Workers KV | 2 h 28 m (about 17:52-20:20) | 90.22% of KV requests failed [P]. Access failed every identity-based login [P]. WARP, Gateway and others were affected [P]; Workers AI, Stream and the dashboard per [S]. | Third-party dependency. | Part of KV's storage backend sat with a third-party cloud provider, its "remaining" one, which had a global outage [P]. Only secondary sources name it as Google Cloud. One write-up links Access's failure to it being fail-closed by design; that is (unverified). Many products depended on KV. Remediation: a redundant backend on Cloudflare's own infrastructure ([rearchitecting-workers-kv-for-redundancy](https://blog.cloudflare.com/rearchitecting-workers-kv-for-redundancy)) [P]. Full removal of the third party was the stated plan; completion is (unverified). | [P] [cloudflare-service-outage-june-12-2025](https://blog.cloudflare.com/cloudflare-service-outage-june-12-2025/) |
| **2025-07-14** 1.1.1.1 | 21:52-22:54 (62 min) | 1.1.1.1 down globally; Gateway DNS degraded. About 23% of edge servers lost IP bindings [P1]. | Latent config. | On June 6, an error attached the 1.1.1.1 prefixes to a pre-production topology. On July 14, adding an offline test location triggered a global refresh that reduced the prefixes to one offline location, withdrawing them [P]. A dormant config was activated by an unrelated change. This was not a BGP hijack [P]. "No canary for this path" and "deprecate hard-coded location lists in favour of progressive deployment" are plausible but unaudited. | [P] [cloudflare-1-1-1-1-incident-on-july-14-2025](https://blog.cloudflare.com/cloudflare-1-1-1-1-incident-on-july-14-2025/) |
| **2025-08-21** AWS us-east-1 | 16:27-19:38, with intermittent latency until 20:18. | Traffic between Cloudflare and us-east-1. | Capacity / traffic engineering. | One customer's cache-fill traffic saturated direct peering with AWS. AWS's BGP withdrawals moved the load onto other links, which then saturated too; one link was already at half capacity. Shared interconnects had no per-tenant fairness. | [P1], URL not captured |
| **2025-09-12** Dashboard/API | From 17:57, about 1 h or more. | CP only; data plane unaffected. | Code bug plus deploy. | A React `useEffect` dependency bug caused repeated calls to Tenant Service, which is on the auth path of every API call. On restart, a thundering herd of re-authentications followed. Remediation: random retry delays and labelling retries. | [P1], URL not captured |
| **2025-11-18** Bot feature file | From about 11:20. Core traffic largely flowing by 14:30 [P]. All systems back at 17:06 [S]. | Nearly all customers. **FL2 customers got 5xx. FL (legacy) customers got bot score 0 on every request**, a false positive for anyone blocking on bot score [P/S]. Turnstile, KV, dashboard login and Access were also hit [P1]. | Generated data. | A ClickHouse permissions change made a query return duplicate rows, and the feature file doubled. It exceeded the proxy's preallocated limit (200 vs about 60 [S]). FL2 called `Result::unwrap()` on the error and panicked: `thread fl2_worker_thread panicked` [P] ([Willison quoting](https://simonwillison.net/2025/Nov/19/matthew-prince/)). Good and bad files alternated because the permissions change was being rolled out node by node, so each 5-min run could land on an updated or an old ClickHouse node [S, ITmedia/@IT summary]. That made it look like a DDoS at first [P1]. Design factors: internally generated config was trusted like code, it propagated instantly to the whole fleet, and the consumer hard-failed instead of using LKG. Remediation: treat internal config like user input, add more global kill switches, review failure modes in core proxy modules [P1]. | [P] [18-november-2025-outage](https://blog.cloudflare.com/18-november-2025-outage/) |
| **2025-12-05** WAF killswitch | 08:47-09:12 (25 min) | About 28% of all HTTP traffic: FL1 customers with the Cloudflare Managed Ruleset [CF/P]. | Config: the emergency killswitch. | Cloudflare was raising the WAF body-buffer size to protect against a React Server Components vulnerability, and that change was rolling out gradually. Separately, an internal WAF testing tool was switched off via the killswitch. This was the first time the killswitch had been applied to a rule with an `execute` action. FL1's Lua then failed with `attempt to index field 'execute' (a nil value)`. FL2 was unaffected [P]. The exact buffer sizes (128 KB to 1 MB) and CVE ID (CVE-2025-55182) are (unverified). The global configuration system did not roll out gradually and propagated within seconds [P; exact wording unaudited]. The emergency path caused the outage, via a latent bug in a rarely used path. Remediation: staged, versioned config, streamlined break-glass access, and fail-open in place of misapplied hard-fail logic. | [P] [5-december-2025-outage](https://blog.cloudflare.com/5-december-2025-outage/) |
| **2026-01-08** 1.1.1.1 CNAME order | Not retrieved. | Some DNS clients failed to resolve. | Code (a cache memory optimisation). | CNAMEs were appended after the final answer instead of before it. This output-compatibility regression was not caught by staged testing. Remediation: revert, and keep the order fixed. | [P1], URL not captured |
| **2026-01-22** Miami IPv6 route leak | 20:25-20:50 (25 min) | About 12 Gbps dropped at peak in Miami; third parties affected. | Policy automation. | Automation removed the Bogotá prefix lists, which left a "route-type internal" match that exported internal routes to peers. Cloudflare called it "very similar" to 2020. Remediation: CI checks for empty or erroneous policy terms, community-based export safeguards, RFC 9234 and ASPA. | [P1], URL not captured |
| **2026-02-20** BYOIP withdrawal | 6 h 07 m in total. About 1,100 prefixes were withdrawn 17:56-18:46. About 800 were restored by about 20:20 (about 2.5 h); the remaining ~300 were restored by hand by 23:03. | About 1,100 of "6,500" prefixes. The post also says "25% of 4,306 BYOIP prefixes"; it gives both denominators. | Automation (API semantics). | A cleanup sub-task sent `pending_delete` with no value. The server read this as *all* BYOIP prefixes, and the task deleted them plus dependent objects, including service bindings, which slowed recovery [P]. **The task was itself part of the Code Orange: Fail Small automation work** [P]. Remediations reported by secondary sources: standardise API flags, rate-limit BGP withdrawals, snapshot config before tasks [S]. "Staging did not cover the case" is (unverified). | [P] [cloudflare-outage-february-20-2026](https://blog.cloudflare.com/cloudflare-outage-february-20-2026/) |

### 3.2 What triggered the outages (*Inference*: our classification)

The table has 17 outages. The 2024-03-26 failover is excluded because it was a recovery, not an outage.

| Trigger class | Count | Incidents |
|---|---|---|
| Config, generated or external data, routing policy | 10 | 2019-07, 2020-07, 2022-06, 2023-07, 2023-10, 2025-07, 2025-11, 2025-12, 2026-01-22, 2026-02 |
| Operator or admin action | 2 | 2025-02, 2025-03 |
| Code deploy | 2 | 2025-09, 2026-01-08 |
| Facility, third-party provider, capacity | 3 | 2023-11, 2025-06, 2025-08 |

- **12 of 17** were triggered by a non-code change or action.
- **5 of 17** were routing incidents: 2020-07, 2022-06, 2025-07, 2026-01-22 and 2026-02.
- Caveats: eight rows are single-checked, and the classification is ours. An earlier draft said "8 of 17 ... majority", which was internally inconsistent; this recount corrects it.

### 3.3 Recurring patterns (*Inference*, from verified rows)

1. **Fast global channels for non-code changes.** The worst events reached the whole fleet within seconds: 2019, Nov 2025 and Dec 2025. Code releases were already staged; config was not.
2. **Consumers hard-failed on input that was well-formed but out of bounds:**
   - a doubled feature file;
   - a regex that exploded CPU use;
   - an unknown DNS record type;
   - a nil after a skipped rule.
3. **Safety and emergency tooling caused or prolonged outages:**
   - the progressive-release pipeline (Jul 2023);
   - the killswitch (Dec 2025);
   - R2 admin tooling that depended on R2 (Feb 2025);
   - the Code Orange cleanup automation (Feb 2026).
4. **Hidden or circular dependencies:**
   - Kafka and ClickHouse only in PDX-04;
   - KV on one third-party provider;
   - Access on KV;
   - dashboard login on Turnstile and KV;
   - R2 admin tooling on R2.
5. **Latent errors were activated by unrelated changes:**
   - Jul 2025: a topology error dormant for 38 days;
   - Dec 2025: an old Lua code path;
   - Oct 2023: the failure appeared only when signatures expired.
6. **Destructive changes went unguarded:**
   - Feb 2026: "delete all" via an empty parameter;
   - Jul 2025: all prefixes reduced to one offline location.
7. **Thundering herds hit the control plane during recovery** (Sep 2025).
8. **Positive evidence:**
   - Separating the CP from the data plane held in Nov 2023 and Sep 2025.
   - Recovery from losing a CP DC fell from about 6 h to 7 min after one programme of work.

### 3.4 Cloudflare's response: "Code Orange: Fail Small"

**The plan, 2025-12-19** ([fail-small-resilience-plan](https://blog.cloudflare.com/fail-small-resilience-plan/)):
- Config changes roll out in controlled phases, modelled on Health Mediated Deployment, "just as we already do for software releases" [P].
- One research pass found this named as the most important workstream; another could not see the ranking wording.
- Failure policy: "fail stale" to the last known good config where possible, otherwise fail open or fail closed case by case [P].
- A break-glass and circular-dependency workstream is consistent with the Dec 5 remediations but was not directly verified.

**Declared complete on 2026-05-01** ([code-orange-fail-small-complete](https://blog.cloudflare.com/code-orange-fail-small-complete/)):
- A new internal system, **Snapstone**, brings progressive rollout, real-time health monitoring and automatic rollback by default to config deployments [P].
- An emergency-access drill on 2026-04-07 involved more than 200 people [P].
- "Backup authorization for 18 internal services" and the qualifier "in most cases" are (unverified).
- Cloudflare says this work would have prevented the Nov 18 and Dec 5 outages. That is a vendor claim.

**Irony worth internalising.** The Feb 2026 BYOIP outage came from automation written *for* this programme. Rollout and automation machinery needs its own guards.

### 3.5 Lessons for our platform

The targets here are our proposals (*Inference*), set against Cloudflare's verified baselines.

1. **Progressive, health-gated rollout for every artifact type.**
   - Stages: canary (1 PoP, at most 1% of traffic), then 10%, 50%, 100%.
   - Each stage compares the cohort against a control cohort on: 5xx, panics, CPU, p99 and per-module errors.
   - Target: a bad config reaches at most 1% of requests and is reverted within 2 min of a gate breach.
   - Baselines: on Nov 18, nearly all customers were affected, with main impact about 11:20-14:30. On Dec 5, 28% of HTTP traffic was affected for 25 min.
2. **Advance slowly, revert fast.**
   - Rolling back to LKG is the only path allowed to go global in under 60 s.
   - Emergency security changes and kill switches take a *compressed* gated lane (about 3-5 min to global). There is never a lane that skips the gates.
3. **Validate on both sides.**
   - The compiler and the edge loader enforce the same schema, size, cardinality and cost limits.
   - On a violation, keep LKG and alert; never panic.
   - Generated artifacts are treated as untrusted input and fuzzed.
4. **Each module declares its failure mode** (fail-stale, fail-open or fail-closed), with tests.
5. **Per-tenant containment.** A malformed config for one tenant must cause zero errors for others.
6. **LKG that knows about expiry.** Each artifact records `max_stale` plus the expiry of anything time-bound in it (certificates, OCSP responses, DNSSEC signatures). The edge alerts at 50% of remaining validity.
7. **Guards on the size of a change.** Changes that withdraw prefixes, delete zones or records, or shrink a footprint beyond a threshold need approval and are applied at a limited rate. Empty selectors never mean "all".
8. **No synchronous dependency** from the data plane on the CP or on any single provider. Admin tools must not depend on the products they manage.
9. **Distribution that cannot cause a thundering herd:** jittered backoff, labelled retries, admission control on the CP.
10. **CP high availability across providers.** Target: config writes possible again within 5 min of losing any region or provider. Cloudflare's 2024 figure was 7 min.
11. **Compatibility canaries per client type**, to catch regressions like the 2026-01 CNAME ordering change.
12. **Per-tenant fairness** on shared links and origin fills, from the 2025-08 incident.

---

## 4. Limitations

1. **Homogeneity means shared fate** (*Inference* from §3). A single build, a single config channel and every service on every server maximise capacity, but also maximise the blast radius of one bad input.

2. **Anycast routing quality depends on BGP and peering.** The literature *bounds* the problem rather than condemning anycast:
   - About 20% of Bing clients were sent to a suboptimal front end, usually still a nearby one ([Calder et al., IMC'15](https://www.microsoft.com/en-us/research/?p=238021)) [P].
   - Only 35% of Microsoft CDN users saw *any* inflation, mostly small, versus more than 95% for root DNS. The authors credit extensive peering ([Koch et al., SIGCOMM'21](https://www.microsoft.com/en-us/research/publication/anycast-in-context-a-tale-of-two-systems/), [PDF](https://par.nsf.gov/servlets/purl/10315384)) [P].
   - We found no Cloudflare-specific inflation figure (unverified).
   - User reports that the customer's plan affects which PoP serves them are (unverified). The docs attribute PoP selection to BGP.
   - An earlier "40% of clients improved by small routing changes" claim had no source and was dropped.

3. **Fixed proxied ports.**
   - Confirmed: HTTP 80, 8080, 8880, 2052, 2082, 2086, 2095; HTTPS 443, 2053, 2083 [P1].
   - 2087, 2096 and 8443 are (unverified).
   - Other ports need Spectrum, which is largely paid.
   - Because anycast IPs are shared, those ports are open for every customer [P1].

4. **Workers limits** ([limits](https://developers.cloudflare.com/workers/platform/limits/)) [P]:
   - CPU: 10 ms on Free; 30 s default on Paid, configurable up to 5 min.
   - Memory: 128 MB per isolate.
   - Subrequests: 50 on Free, 10,000 on Paid (raisable to 10 M per the Feb 2026 changelog).

5. **KV consistency** ([how KV works](https://developers.cloudflare.com/kv/concepts/how-kv-works/)) [P]:
   - Other locations may see a write "up to 60 seconds or more" later.
   - 1 write/s per key through the binding (the REST API allows less).
   - Values up to 25 MiB; keys up to 512 bytes.
   - Default `cacheTtl` is 60 s; the minimum dropped to 30 s in 2026.
   - "Not found" results are cached too [P1]. The official workaround routes writes through Durable Objects [P1].
   - "KV Instant" reports p50 107 ms, p95 181 ms and p99 256 ms replication [CF]. Comparisons with classic KV are not like-for-like. A third-party guide described it as private beta in Oct 2026, so it should not be treated as GA.

6. **Durable Objects:** one location and single-threaded. That means latency for distant users (*Inference*) and a per-object throughput ceiling (§2).

7. **Lock-in** (*Inference*): bindings, the DO actor model and KV semantics have no portable equivalent. The open-source `workerd` softens this only for the runtime; how much is (unverified).

8. **Long-tail caching is paid or Enterprise.** Cache Reserve is paid and Generic Global is Enterprise-only (§2).

9. **Plan gating** [P unless noted]:
   - Page Rules quotas: Free 3, Pro 20, Business 50, Enterprise 125.
   - Rate-limiting rules: 1, 2, 5 and 100 for Free, Pro, Business and Enterprise.
   - WAF custom-rule counts of 5, 20, 100 and 1,000 are (unverified).
   - Account-level rulesets and Advanced Rate Limiting are Enterprise-only [P1].
   - Deeper TLS coverage is paid.
   - False-positive feedback is Enterprise-only [P1].

10. **Analytics are sampled.** Rare events can be missed [P].

---

## 5. Usability

**Praised:**
- a generous free tier and simple onboarding;
- one expression language across products;
- outbound-only tunnels;
- candid post-mortems.

**Pain points:**
- **Product sprawl and overlapping rule systems.**
  - Page Rules are being split into Configuration, Cache, Origin, Redirect, Transform and Compression Rules, plus WAF custom rules.
  - New Free, Pro and Business accounts lost Page Rules on 2024-07-01 [P].
  - Some settings, such as Auto Minify, are not migrated [S].
  - The deadline kept moving: "throughout 2025", then "late 2025 or beyond". The Oct 2026 docs promise only "advance notification" [P/S].
- **Phase semantics.** To know what applies to a request, a user has to run the pipeline in their head: phase order, account-vs-zone precedence, and terminating vs non-terminating actions (*Inference* from [P] doc rules).
- **Terraform provider v5.** It was a rewrite with breaking changes.
  - A "high number of issues" was acknowledged from at least v5.13.0 (Nov 2025).
  - It had perpetual diffs, for example `cloudflare_dns_records` updating in place on every run.
  - State upgraders for 26 resources arrived in v5.20.0.
  - `tf-migrate` shipped, and "v5 is stable" was declared on 2026-04-24 [P].
  - *Inference:* generating the SDK traded stable, hand-tuned diffs for coverage.
- **Debugging is hard to see into.**
  - Cloudflare Trace *simulates* which rules would match; it is not a record of a real request. Log Explorer covers history [P1].
  - Customers see generic 5xx or challenge pages, and bot scores are opaque.
  - WARP and corporate proxies that strip the User-Agent are known false-positive triggers [P1].
  - Cloudflare's own engineers first suspected a DDoS on Nov 18 [P1].
- **TLS depth.** Certificates for sub-subdomains are not free (§2).

---

## 6. Performance

**Proxy:**
- FL2: about 10 ms lower median response time and about 25% better on third-party CDN tests (Sept 2025) [CF].
- Pingora: about 70% less CPU and 67% less memory (2022) [CF].

**Edge compute:**
- Isolates started in about 5 ms and used about 3 MB versus 35 MB for a Node process (2018 figures, later described as historical) ([cloud-computing-without-containers](https://blog.cloudflare.com/cloud-computing-without-containers/)) [CF].

**Config reads:**
- Local Quicksilver reads take about 500 µs [CF, P1].

**DDoS:**
- Autonomous mitigation at multi-Tbps scale (§1) [CF/S].

**Routing:**
- Mitigations include Traffic Manager, Plurimog and dense presence at internet exchanges (Cloudflare reports 258 IXPs [CF, P1]).
- No independent Cloudflare latency comparison was collected (unverified).

**Caching:**
- The tiered cache and Cache Reserve improve offload. The only quantified case is vendor-reported (Docker Hub, §2).

---

## 7. Operational complexity

**For Cloudflare:**
- Two production proxies (FL1 and FL2) for years meant two separate failure surfaces (Nov 18 and Dec 5).
- Config-store growth (1.6 TB, about +50% a year) forced new node roles and MVCC handling.
- An analytics system (ClickHouse) fed the data plane.
- Rollout and automation machinery became a failure source in its own right (Jul 2023, Feb 2026).
- The internal dependency graph had to be discovered through outages: KV on a third party, Access on KV, R2 admin on R2.

**For customers:**
- overlapping rule products and phase semantics;
- plan tiers that decide which safety features exist;
- choosing among 3+ cache topologies;
- a breaking Terraform migration;
- port limits;
- debugging by simulation.

---

## 8. Strengths to keep (do not regress)

- Autonomous, unmetered DDoS absorption.
- A data plane that keeps serving when the control plane is down.
- An outbound-only tunnel.
- A generous free tier and simple onboarding.
- No-egress-fee, strongly consistent object storage.
- One expression language.
- Near-zero cold-start compute.
- Candid post-mortems.
- Fast CP failover once fixed: 7 min in 2024.

---

## 9. Gaps this exposes in our current design (*Inference*)

These map to `docs/ARCHITECTURE.md`.

1. **Principle 4, long-poll of a single global "latest":** this behaves like an instant global push, the same failure shape as Nov 2025 and Dec 2025. The CP must target a revision *per cohort*.
2. **Principle 5, fail static:** LKG helps only if the edge notices something is wrong. We need three things: per-module limits enforced before the swap (gate 3 exists), a post-swap watchdog that auto-reverts, and `max_stale` or expiry tracking for each artifact (the Oct 2023 lesson).
3. **One full snapshot holds every tenant.** Errors must be contained per tenant at evaluation time (2019, Dec 2025).
4. **Atomic swap also applies destructive diffs atomically.** A snapshot that drops 25% of prefixes is still "valid". We need guards on the size of a diff (Feb 2026, Jul 2025).
5. **Routing state** (future BGP announcements and IP bindings) must go through the same gated pipeline. Five of the 17 incidents were routing incidents.
6. **Anything the data plane fetches at runtime outside the snapshot** needs an explicit fail-stale policy: identity, KV-like stores, certificate issuance.
7. **Full-state distribution costs O(total config) per change per edge,** and the CP is the only distribution point. That conflicts with "no single provider" and will not scale; Quicksilver needed new node roles at 1.6 TB.
8. **A restarted CP will face a reconnect herd** (Sep 2025).

---

## 10. Open verification items (re-check when `blog.cloudflare.com` and `developers.cloudflare.com` are allowed)

- Nov 18: whether the 200/60 feature limit appears in the primary text; the 17:06 recovery time; the remediation list.
- Dec 5: the 128 KB to 1 MB buffer change and the CVE-2025-55182 link; the exact "does not perform gradual rollouts" wording.
- Code Orange: the "most important workstream" wording; "in most cases"; "backup authorization for 18 internal services".
- Post-mortem URLs and details for the eight single-checked incidents: 2020-07, 2023-07, both 2025 R2 incidents, 2025-08, 2025-09, 2026-01-08, 2026-01-22.
- Incidents from Mar to Dec 2026, including the reported 2026-10-19 Cloudflare One event.
- WAF custom-rule plan counts, the Tunnel replica limit, ports 2087/2096/8443, the "477 DCs" attack detail, and 1.1.1.1's ECS behaviour.
