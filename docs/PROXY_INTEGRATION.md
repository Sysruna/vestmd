# Proxy Integration Guide (`vestmd` v0.1.0-alpha)

## 1. Open-Core Boundary
- **`vestmd` (Public Open Source, Keyless):** Parses `VEST.md`, issues DPoP-bound Ed25519 `vest+jwt` tokens, evaluates monotonic delegation, enforces 4 Confused-Deputy parameter guards, validates RFC 8785 JCS HITL receipts, emits IETF AIMS §11 audit events, and signs Revocation Closure receipts.
- **Credential proxy (Operator Side, Private):** Holds upstream credentials in your own Vault/KMS, operates the inline **Fail-Closed L7 Credential Proxy**, serves the anti-automation-bias HITL approval UI, executes upstream Revocation Closure barriers, and persists `vestmd.audit.v1` events to the audit store you operate.

## 2. Recommended Proxy Endpoints
| Proxy Endpoint | Backing `vestmd` Call | Notes |
|---|---|---|
| `GET /api/vest/policies` | `GET /v1/policies` | Lists active pinned `VEST.md` policies |
| `POST /api/vest/issue` | `POST /v1/vest/issue` | Verifies caller `rolemd` compilation first, binds agent's `dpop_jkt` |
| `POST /api/vest/check` | `POST /v1/vest/check` or `POST /access/v1/evaluation` | Forwards `Authorization: DPoP`, `DPoP`, `Mcp-Method`, `Mcp-Name` |
| `POST /api/vest/delegate` | `POST /v1/vest/delegate` | Monotonic attenuation for sub-agent fan-out |
| `POST /api/vest/revoke` | `POST /v1/vest/revoke` | Must execute upstream barriers and pass `upstream_barrier_results` |

## 3. Mandatory Upstream Revocation Closure Barriers (Operator Side)
Before marking a revocation `CLOSED`, the credential proxy must execute provider-specific kill steps and pass results in `upstream_barrier_results`:
1. **PostgreSQL (`proxy_pg_terminate_backend`):** Execute `SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = '{{dynamic_role}}';` so active TCP sessions cannot outlive Vault lease expiry.
2. **GitHub (`proxy_github_iat_revoke`):** Call GitHub App `DELETE /installation/token` for the session's Installation Access Token.
3. **Zendesk / Stripe / K8s:** Revoke short-lived OAuth/SA tokens and drop active proxy session routes.

## 4. Production Redis Deployment (<10 ms p99)
Load `vestmd/lua/check_and_consume.lua` and `vestmd/lua/hitl_consume.lua` into Same-AZ Redis (`EVALSHA`) to combine O(1) `root_epoch` revocation, `chain_ids` lookup, and shared `max_calls` atomic `INCR` in a single network round-trip.
