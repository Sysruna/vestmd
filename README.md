<p align="center">
  <img src="./assets/banner.svg" alt="vestmd — JIT Least-Privilege Delegation & Confused-Deputy Parameter Guards" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/Sysruna/vestmd/actions/workflows/ci.yml"><img src="https://github.com/Sysruna/vestmd/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/Sysruna/vestmd/actions/workflows/contracts.yml"><img src="https://github.com/Sysruna/vestmd/actions/workflows/contracts.yml/badge.svg" alt="Contracts" /></a>
  <a href="https://github.com/Sysruna/vestmd/releases/tag/v0.2.2"><img src="https://img.shields.io/badge/Contracts-v0.2.2-8b5cf6?style=flat-square" alt="Contracts v0.2.2" /></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/Code-Apache_2.0-3b82f6?style=flat-square" alt="Apache-2.0" /></a>
  <a href="./docs/AUTHZEN_ADAPTER.md"><img src="https://img.shields.io/badge/OpenID-AuthZEN_1.0-10b981?style=flat-square" alt="OpenID AuthZEN 1.0" /></a>
  <a href="./llms.txt"><img src="https://img.shields.io/badge/AI%20Index-llms.txt-22d3ee?style=flat-square" alt="llms.txt" /></a>
</p>

# vestmd (`VEST.md`)

[Korean (`README.ko.md`)](./README.ko.md) · [Agent Spec (`llms.txt`)](./llms.txt) · [Full Context (`llms-full.txt`)](./llms-full.txt) · [Showcase](https://www.sysruna.com/oss/vestmd)

**Just-In-Time (JIT) Least-Privilege Delegation, Confused-Deputy Parameter Guards & O(1) Cascade Revocation Engine for AI Agents.**

`vestmd` is the open-core policy enforcement companion to [`rolemd` (`ROLE.md`)](https://github.com/Sysruna/rolemd). While `ROLE.md` defines *static* occupational guardrails, **`VEST.md`** issues DPoP-bound Ed25519 session leases, inspects every tool argument at runtime against CVE-tested parameter guards, verifies single-use RFC 8785 JCS HITL receipts against TOCTOU drift, and revokes entire delegation trees atomically.

### Security Gaps Closed by `vestmd`

| Runtime Agent Risk | How `vestmd` Enforces Zero-Trust |
| :--- | :--- |
| **Stolen bearer tokens replayed across hosts** | Mandatory **RFC 9449 DPoP (`cnf.jkt`)** Ed25519 `vest+jwt` binding; rejects Bearer downgrade |
| **SQL injection, `.git`/`.env` writes, SSRF & shell escapes** | 4 deep **parameter guards**: `sql_ast_readonly`, `canonical_path_and_git`, `ssrf_dns_pin`, `argv_typed` |
| **Sub-agent fan-out & privilege escalation** | Multi-hop attenuation (`child.exp <= parent.exp`), shared Redis Lua quota & O(1) `root_epoch` kill-switch |
| **Confusing AuthZEN PDP integration** | Drop-in `POST /access/v1/evaluation` (`200` + `decision: false`, never `403`) & `/.well-known/authzen-configuration` |

### Enforcement Request Flow

```mermaid
flowchart LR
  PEP["Agent / MCP Proxy
(Mcp-Method + DPoP)"] -->|"POST /v1/vest/check
or AuthZEN /evaluation"| CORE["vestmd Policy Engine
(VEST.md + JCS Params)"]
  CORE --> GUARDS["4 Parameter Guards
(SQL AST · Git/Path · DNS SSRF · argv)"]
  CORE --> LUA["Redis Lua Atomics
(Quota · epoch · HITL SETNX)"]
  GUARDS --> DEC["AuthZEN Decision (HTTP 200)
+ Signed Audit Receipt"]
  LUA --> DEC
```

> **Status: `v0.2.2` is the contract-version close-out on top of the `v0.2.1` hotfix.** It ships the
> shared contracts as byte-identical copies of `sysruna-shared-contracts-v0.2.2.zip` (14 URN kinds,
> reverse-domain namespaces, `receipt_version: "0.2.2"`) and brings the AuthZEN adapter example URNs and
> the REUSE/SPDX statements in line with that standard. The runtime package remains `0.1.0a1`;
> `docs/P0_CONFORMANCE.md` states exactly which P0 items are implemented and which are locked for the
> runtime owner. No runtime module changed in this release. See [`llms.txt`](./llms.txt) for machine-readable indexing.

## Standard Positioning (2026)
- **IETF WIMSE / AIMS (`draft-ietf-wimse-aims-01`)**: Implements the declarative policy format & mission-to-authority scoping layer intentionally left out-of-scope by AIMS §10.1 & §12, and emits all 7 required AIMS §11 audit fields (`vestmd.audit.v1`).
- **OpenID AuthZEN 1.0**: Exposes a drop-in `POST /access/v1/evaluation` adapter alongside `/v1/vest/check`; a denial is `HTTP 200` + `{"decision": false}`, never `403` (`docs/AUTHZEN_ADAPTER.md`).
- **MCP Authorization (2026-07-28)**: Reads `Mcp-Method` and `Mcp-Name` HTTP headers for fast pre-body routing and enforcement — as routing hints, never as authority.
- **Zero-Trust Execution Boundary**: `vestmd` is a **keyless** policy & token engine. Upstream SaaS/DB credentials never enter the LLM context and are brokered strictly by an inline L7 Credential Proxy (a `credential proxy` you operate, e.g. an internal API gateway).

## Architecture Highlights (v0.1.0-alpha runtime)
1. **Ed25519 Flat JWT (`typ: "vest+jwt"`) + Mandatory DPoP (`cnf.jkt`, RFC 9449)**: Rejects Bearer downgrade; v2 plugin interface reserved for offline Eclipse Biscuit meshes.
2. **Single-RTT Atomic Revocation & Shared Root-Epoch Quota**: Ships production Redis Lua scripts (`vestmd/lua/check_and_consume.lua`, `hitl_consume.lua`) preventing multi-agent Fan-Out call-limit amplification and enabling O(1) `root_epoch` kill-switches with signed **Revocation Closure** receipts (`CLOSED` / `PARTIAL` / `FAILED` / `UNKNOWN`).
3. **4 Confused-Deputy Parameter Guards**:
   - `canonical_path_and_git` — Reject-never-repair normalization, `.github/workflows` / `.git` / `.env` hard deny, Git mode `120000` symlink & force refspec (`+refs/...`) blocking.
   - `sql_ast_readonly` — Pure-Python SQL AST parser blocking multi-statement escapes, CTE writes (`WITH m AS (INSERT ...)`), `COPY ... TO PROGRAM`, `SET TRANSACTION READ WRITE`, and unsafe functions.
   - `ssrf_dns_pin` — HTTPS-only, IMDS/RFC1918/IPv6 ULA blocking, 302 redirect rejection, DNS pinning.
   - `argv_typed` — Blocks raw shell (`bash -c`) and environment-variable prefix injections (`LD_PRELOAD=`, `PGOPTIONS=`).
4. **RFC 8785 (JCS) HITL Integrity Binding**: Canonical SHA-256 `params_digest` + live `context_state_hash` (TOCTOU drift check) + atomic single-use consumption (`SETNX`), with step-up approval that the PEP cannot assert (`docs/AUTHZEN_ADAPTER.md` §3).
5. **7 Seed `VEST.md` Policies**: Covering OWASP MCP Risk Tiers 0–4 and mapped 1:1 to all 16 base roles of `rolemd` `v0.2.0` (the 16th, `read-only-infra-auditor`, is bound to the read-only infra triage policy).
6. **Multi-hop trust chain**: `child.exp <= parent.exp`, monotonic scope attenuation, depth and fan-out bounds, O(1) cascade revocation (`docs/TRUST_CHAIN.md`).

## Shared lightweight contracts (`v0.2.2`)

Five JSON Schema contracts with zero runtime dependencies, shipped **byte-identically** by all six
repositories of the standard (`vestmd`, `fromfive`, `rolemd`, `agentapis`, `syncdok`, `vroker`) at the
single path `schemas/contracts/`, with one `contracts.lock.json` that pins the SHA-256 of every file.
Every contract carries the same `$id` under `https://schemas.sysruna.com/contracts/0.2.2/`, so the same
document resolves to the same URL from every product — no per-repository variant.

| Contract | Bytes | `sha256` prefix |
|---|---|---|
| [`schemas/contracts/identifier.schema.json`](./schemas/contracts/identifier.schema.json) — URN + digest | 1329 | `e9075b28…` |
| [`schemas/contracts/schema-pin.schema.json`](./schemas/contracts/schema-pin.schema.json) — version & pin | 1221 | `92320fc9…` |
| [`schemas/contracts/authzen-decision.schema.json`](./schemas/contracts/authzen-decision.schema.json) — AuthZEN 1.0 decision | 1319 | `79dc5061…` |
| [`schemas/contracts/problem.schema.json`](./schemas/contracts/problem.schema.json) — RFC 9457 problem | 1855 | `9100d00d…` |
| [`schemas/contracts/receipt.schema.json`](./schemas/contracts/receipt.schema.json) — receipt envelope | 3322 | `f93a9137…` |

Rules (full text in [`docs/CONTRACTS.md`](./docs/CONTRACTS.md), digests in
[`schemas/contracts/contracts.lock.json`](./schemas/contracts/contracts.lock.json)): a policy **denial**
is `HTTP 200` with `{"decision": false}` (OpenID AuthZEN 1.0); `401`/`403` are transport/authentication
failures and carry RFC 9457 `application/problem+json` with `retryable` and `trace_id` (plus an RFC 6750
`WWW-Authenticate` challenge on `401`); numbers are compared only after RFC 8785 canonicalisation and an
Invariant-Culture parse, and anything unparsable fails closed. A PEP discovers the PDP and its endpoints
at `GET /.well-known/authzen-configuration` ([`docs/AUTHZEN_ADAPTER.md`](./docs/AUTHZEN_ADAPTER.md) §4).

Product schemas (`schemas/*.schema.json`) keep their own index: [`schemas/README.md`](./schemas/README.md).

## Quickstart
```bash
# 1. Validate all 7 seed policies & cross-check against all 16 rolemd URNs
python3 -m vestmd.cli validate

# 2. Run the 3-Gate verification suite (including 2026 CVE adversarial tests)
python3 -m unittest discover -s tests -v

# 3. Start the keyless HTTP API v1 + OpenID AuthZEN 1.0 server
python3 -m vestmd.cli serve --port 8081
```

## HTTP API v1
| Endpoint | Purpose |
|---|---|
| `GET /health` | Liveness & policy count |
| `GET /v1/policies` | List loaded `VEST.md` policies |
| `POST /v1/vest/issue` | Issue DPoP-bound Ed25519 `vest+jwt` token for a `rolemd` role |
| `POST /v1/vest/check` | Check revocation, shared quota, tool allow/forbid, param guards & HITL receipt (supports `Mcp-Method`/`Mcp-Name` headers) |
| `POST /v1/vest/delegate` | Monotonically attenuated sub-agent delegation (depth & fan-out bounded) |
| `POST /v1/vest/revoke` | O(1) `root_epoch` or branch `jti` revocation with signed Closure Receipt |
| `POST /access/v1/evaluation` | OpenID AuthZEN 1.0 compatible PDP adapter (`200` + `decision: false` on denial) |

## Docs
- [`docs/CONTRACTS.md`](./docs/CONTRACTS.md) — the shared contract set, the lock and its digests, URN grammar, the decision-vs-error table and the six-repository change policy.
- [`docs/AUTHZEN_ADAPTER.md`](./docs/AUTHZEN_ADAPTER.md) — AuthZEN 1.0 mapping, PDP discovery at `/.well-known/authzen-configuration`, the "denial is not an error" rule, and why a PEP can never assert its own approval (bounded grants, issue #521).
- [`docs/TRUST_CHAIN.md`](./docs/TRUST_CHAIN.md) — WIMSE multi-hop attenuation, CAEP `session-revoked` cascade, JCS canonicalisation, Invariant-Culture numbers, fail-closed defaults.
- [`docs/P0_CONFORMANCE.md`](./docs/P0_CONFORMANCE.md) — every P0 item with status (done / locked / gap) and the file that proves it.
- [`docs/PROXY_INTEGRATION.md`](./docs/PROXY_INTEGRATION.md) — how to sit `vestmd` behind your own credential proxy, and which upstream Revocation Closure barriers the operator side must run.
- [`docs/RELEASING.md`](./docs/RELEASING.md) — OIDC Trusted Publishing, manual approval gate, immutable tags.
- [`docs/decisions/`](./docs/decisions/) — accepted design decisions.

## Governance
- [CONTRIBUTING.md](./CONTRIBUTING.md) — DCO 1.1 on every commit, contract change policy, fail-closed rule.
- [DISPUTES.md](./DISPUTES.md) — how a disagreement about behaviour, conformance, licensing or the project name is raised and decided.
- [SECURITY.md](./SECURITY.md) — private advisory process, in-scope findings, supported versions.
- [NOTICE](./NOTICE) — licences and cited standards.

## License
- Copyright 2026 vestmd contributors (Sysruna).
- Engine, HTTP API, Lua scripts, JSON schemas (`schemas/`, including `schemas/contracts/`), adversarial tests: **Apache-2.0** — see [LICENSE](./LICENSE) and [`LICENSES/Apache-2.0.txt`](./LICENSES/Apache-2.0.txt).
- Seed `VEST.md` policy templates (`policies/`): **Apache-2.0 OR CC-BY-4.0** — see [LICENSE-POLICIES](./LICENSE-POLICIES) and [`LICENSES/CC-BY-4.0.txt`](./LICENSES/CC-BY-4.0.txt).

## Part of the Open AI Agent Stack ([Sysruna](https://github.com/Sysruna))

Every Sysruna module runs standalone or connects via shared `v0.2.2` contracts (machine summary: [`llms.txt`](./llms.txt)):

- **[`ufq-id`](https://github.com/Sysruna/ufq-id)** — Post-quantum ephemeral agent identity (`ML-KEM-768` TOFU + `BLAKE3` ratchet + Redis Lua CAS)
- **[`rolemd`](https://github.com/Sysruna/rolemd)** — Portable `ROLE.md` job profiles, monotonic safety merge & `SKILL.md` / `AGENTS.md` compiler
- **[`vestmd`](https://github.com/Sysruna/vestmd)** — `VEST.md` JIT least-privilege delegation, AuthZEN 1.0 & confused-deputy parameter guards
- **[`agentapis`](https://github.com/Sysruna/agentapis)** — Machine-readable catalog of agent-allowed APIs, MCP servers & x402 endpoints
- **[`syncdok`](https://github.com/Sysruna/syncdok)** — ToS-safe multi-agent docking hub uniting CLI agents, BYOK APIs & local models for one owner
- **[`fromfive`](https://github.com/Sysruna/fromfive)** — Standalone personal AI staff & zero-token 5-minute pulse watcher with hard cost circuit breakers
- **[`vroker`](https://github.com/Sysruna/vroker)** — Open `VROKER.md` protocol for agent sourcing, barter credits & deterministic milestone escrow

## Topics

`vestmd` · `vest-md` · `ai-agents` · `agent-security` · `authorization` · `authzen` · `wimse` · `dpop` · `least-privilege` · `confused-deputy` · `sandboxing` · `policy-engine` · `jit-access` · `mcp-security` · `redis-lua` · `zero-trust` · `json-schema` · `open-source` · `security` · `sysruna`

<!-- sysruna-ecosystem-v022 -->
## Sysruna Agent-Native Control Plane (31 Modular Repositories)

Every module in the **[Sysruna](https://github.com/Sysruna)** ecosystem is **100% standalone**, vendor-neutral, licensed under **Apache-2.0**, and shares **byte-pinned `v0.2.2` Draft 2020-12 JSON Schema contracts**, **RFC 9457 Problem Details**, and **stateless MCP `2026-07-28`**. Compose any subset independently or orchestrate **29 registered downstream services** behind [`Sysruna/ereon`](https://github.com/Sysruna/ereon) (`factscan` incubates Stage-1 inside `siftdex`).

- **Identity & Secrets**: [`ufq-id`](https://github.com/Sysruna/ufq-id) · [`safedok`](https://github.com/Sysruna/safedok) · [`sigpass`](https://github.com/Sysruna/sigpass)
- **Governance, Evaluation, Grants & Discovery**: [`rolemd`](https://github.com/Sysruna/rolemd) · [`vestmd`](https://github.com/Sysruna/vestmd) · [`agentapis`](https://github.com/Sysruna/agentapis) · [`toolskim`](https://github.com/Sysruna/toolskim) · [`gorigate`](https://github.com/Sysruna/gorigate) · [`spanproof`](https://github.com/Sysruna/spanproof) · [`seednow`](https://github.com/Sysruna/seednow) · [`factscan`](https://github.com/Sysruna/factscan)
- **Memory, Kinship & Routing**: [`memseal`](https://github.com/Sysruna/memseal) · [`wayve`](https://github.com/Sysruna/wayve) · [`fromfive`](https://github.com/Sysruna/fromfive) · [`folkdex`](https://github.com/Sysruna/folkdex)
- **Execution, Browser, Voice, KVM, Spatial & Alerts**: [`kaged`](https://github.com/Sysruna/kaged) · [`leowser`](https://github.com/Sysruna/leowser) · [`clearsip`](https://github.com/Sysruna/clearsip) · [`knokup`](https://github.com/Sysruna/knokup) · [`brefin`](https://github.com/Sysruna/brefin) · [`cellvane`](https://github.com/Sysruna/cellvane) · [`siftdex`](https://github.com/Sysruna/siftdex) · [`keyhelm`](https://github.com/Sysruna/keyhelm) · [`tiltmo`](https://github.com/Sysruna/tiltmo)
- **Orchestration, Stage, Intents, Intake & Settlement**: [`ereon`](https://github.com/Sysruna/ereon) · [`syncdok`](https://github.com/Sysruna/syncdok) · [`relaypad`](https://github.com/Sysruna/relaypad) · [`vroker`](https://github.com/Sysruna/vroker) · [`mimeroom`](https://github.com/Sysruna/mimeroom) · [`podtap`](https://github.com/Sysruna/podtap) · [`askbay`](https://github.com/Sysruna/askbay)

Indexes: [Portal (`www.sysruna.com/oss`)](https://www.sysruna.com/oss) · [Org Profile](https://github.com/Sysruna) · [OSS Benchmarks](https://github.com/Sysruna/.github/blob/main/docs/OSS_BENCHMARKS.md) · [`llms.txt`](https://www.sysruna.com/llms.txt) · [`llms-full.txt`](https://www.sysruna.com/llms-full.txt)
<!-- /sysruna-ecosystem-v022 -->

## RFC-001 (v2) Compatibility (`v0.3.0`)

RFC-001 (v2) cross-room share guard (`vestmd/share_guard.py`, `POST /v1/vest/evaluate-share`, `POST /v1/vest/verify-share-approval`, RFC 8785 JCS binding, atomic single-use receipts) and `vest-messenger-friend-minimal.vest.md` preset.
