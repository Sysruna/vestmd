# vestmd (`VEST.md`)

**JIT Least-Privilege Delegation, Confused-Deputy Parameter Guards & Cascade Revocation Engine for AI Agents.**

`vestmd` is the open-core companion to [`rolemd` (`ROLE.md`)](https://github.com/wgd85/rolemd). While `ROLE.md` defines *static* agent roles, risk tiers, and regulatory disclaimers, **`VEST.md`** enforces *session-scoped* Just-In-Time (JIT) authority: issuing sender-constrained tokens, monotonically attenuating sub-agent delegations, blocking parameter-level Confused Deputy bypasses, verifying single-use HITL approvals against TOCTOU drift, and executing O(1) cascade revocation.

## Standard Positioning (2026)
- **IETF WIMSE / AIMS (`draft-ietf-wimse-aims-01`)**: Implements the declarative policy format & mission-to-authority scoping layer intentionally left out-of-scope by AIMS §10.1 & §12, and emits all 7 required AIMS §11 audit fields (`vestmd.audit.v1`).
- **OpenID AuthZEN 1.0**: Exposes a drop-in `POST /access/v1/evaluation` adapter alongside `/v1/vest/check`.
- **MCP Authorization (2026-07-28)**: Reads `Mcp-Method` and `Mcp-Name` HTTP headers for fast pre-body routing and enforcement.
- **Zero-Trust Execution Boundary**: `vestmd` is a **keyless** policy & token engine. Upstream SaaS/DB credentials never enter the LLM context and are brokered strictly by an inline L7 Credential Proxy (a `credential proxy` you operate, e.g. an internal API gateway).

## Architecture Highlights (v0.1.0-alpha)
1. **Ed25519 Flat JWT (`typ: "vest+jwt"`) + Mandatory DPoP (`cnf.jkt`, RFC 9449)**: Rejects Bearer downgrade; v2 plugin interface reserved for offline Eclipse Biscuit meshes.
2. **Single-RTT Atomic Revocation & Shared Root-Epoch Quota**: Ships production Redis Lua scripts (`vestmd/lua/check_and_consume.lua`, `hitl_consume.lua`) preventing multi-agent Fan-Out call-limit amplification and enabling O(1) `root_epoch` kill-switches with signed **Revocation Closure** receipts (`CLOSED` / `PARTIAL` / `FAILED` / `UNKNOWN`).
3. **4 Confused-Deputy Parameter Guards**:
   - `canonical_path_and_git` — Reject-never-repair normalization, `.github/workflows` / `.git` / `.env` hard deny, Git mode `120000` symlink & force refspec (`+refs/...`) blocking.
   - `sql_ast_readonly` — Pure-Python SQL AST parser blocking multi-statement escapes, CTE writes (`WITH m AS (INSERT ...)`), `COPY ... TO PROGRAM`, `SET TRANSACTION READ WRITE`, and unsafe functions.
   - `ssrf_dns_pin` — HTTPS-only, IMDS/RFC1918/IPv6 ULA blocking, 302 redirect rejection, DNS pinning.
   - `argv_typed` — Blocks raw shell (`bash -c`) and environment-variable prefix injections (`LD_PRELOAD=`, `PGOPTIONS=`).
4. **RFC 8785 (JCS) HITL Integrity Binding**: Canonical SHA-256 `params_digest` + live `context_state_hash` (TOCTOU drift check) + atomic single-use consumption (`SETNX`).
5. **7 Seed `VEST.md` Policies**: Covering OWASP MCP Risk Tiers 0–4 and mapped 1:1 to all 15 real `rolemd` `v0.1.0-alpha` URNs.

## Quickstart
```bash
# 1. Validate all 7 seed policies & cross-check against all 15 rolemd URNs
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
| `POST /access/v1/evaluation` | OpenID AuthZEN 1.0 compatible PDP adapter |

## Docs
- [`docs/PROXY_INTEGRATION.md`](docs/PROXY_INTEGRATION.md) — how to sit `vestmd` behind your own credential proxy, and which upstream Revocation Closure barriers the operator side must run.

## License
- Copyright 2026 vestmd contributors (wgd85).
- Engine, schemas, Lua scripts, tests: **Apache-2.0** — see [LICENSE](./LICENSE).
- Seed `VEST.md` policy templates (`policies/`): **Apache-2.0 OR CC-BY-4.0** — see [LICENSE-POLICIES](./LICENSE-POLICIES).
