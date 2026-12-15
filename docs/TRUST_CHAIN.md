# Delegation Trust Chain: WIMSE attenuation, CAEP revocation, canonical numbers (`v0.2.0`)

This document fixes the invariants every hop of a delegated session must satisfy, what happens when a
parent session is revoked, and how numbers and JSON are canonicalised before they decide anything.

## 1. Multi-hop attenuation (IETF WIMSE pattern)

A parent token may delegate to a child (`POST /v1/vest/delegate`). Every hop must verify, **offline**,
from the presented bytes:

| Invariant | Rule | On violation |
|---|---|---|
| **Parent binding** | The child carries the digest of the exact parent token it descends from (`parent_token_hash` = base64url(SHA-256(parent compact JWS))). A child whose recorded parent hash does not match the token actually presented is rejected. | `PARENT_HASH_MISMATCH` |
| **Parent signature** | The parent is a valid `vest+jwt` under the issuing key; a child is never accepted on the strength of the child alone. | `INVALID_PARENT` |
| **Expiry monotonicity** | `child.exp <= parent.exp`, always. Remaining lifetime is inherited, never extended. | `EXPIRY_EXTENDED` |
| **Scope monotonicity** | `child.effective_tools ⊆ parent.effective_tools`; risk tier may only narrow; `forbid_tools` is inherited and cannot be removed. | `MONOTONIC_ATTENUATION_VIOLATION` |
| **Depth bound** | `child.depth = parent.depth + 1` and `child.depth <= max_delegation_depth`. | `DEPTH_EXCEEDED` |
| **Fan-out bound** | Every child increments the shared `root_epoch` counter atomically; `max_fanout` is enforced in one Redis Lua round trip. | `FANOUT_EXCEEDED` |
| **Shared quota** | `max_calls` is counted on the root epoch, not per token, so N delegated tokens cannot multiply the budget. | `QUOTA_EXHAUSTED` |
| **Chain record** | `chain_ids` lists every `jti` from root to leaf, in order, so a revocation at any node is resolvable in O(1). | — |

Why each matters: an offline verifier that checks only the child can be handed a child whose parent
was revoked, expired, or narrowed — the classic multi-hop confusion. Binding all three (hash,
expiry, scope) makes the chain self-authenticating without a network call.

Current runtime state: parent signature, expiry, scope, depth, fan-out and shared quota are
implemented (`vestmd/engine.py`, `vestmd/lua/check_and_consume.lua`). `parent_token_hash` is
recorded as `parent_jti` only — the digest binding is **pending runtime** and is required by this
contract before a chain may cross an untrusted boundary.

## 2. Cascade revocation (OpenID CAEP `session-revoked`)

Revocation is a *closure*, not an attempt.

1. **Root epoch revocation** — bumping `root_epoch` invalidates every token whose `root_epoch`
   matches, in O(1), including tokens issued before the bump and any still-delegating child.
2. **Branch revocation** — revoking a `jti` invalidates that node and every descendant whose
   `chain_ids` contains it.
3. **Closure must be proven upstream.** A session is not `CLOSED` until each provider barrier has
   run and reported: `pg_terminate_backend` for database sessions, GitHub App
   `DELETE /installation/token` for repository tokens, OAuth/SA token revocation and session-route
   drop for the rest. `POST /v1/vest/revoke` returns `CLOSED` / `PARTIAL` / `FAILED` / `UNKNOWN`
   with a signed closure receipt (`schemas/revocation_closure.schema.json`); `UNKNOWN` is never
   reported as `CLOSED`.
4. **CAEP signal.** A revoked parent must produce an OpenID CAEP `session-revoked` event carrying:
   `subject` (`sub` + `delegated_user_id`), the revoked session identifier (`root_epoch` or `jti`),
   `event_timestamp`, the closure status, and the trace id — so downstream resource servers that
   cached an authorisation can drop it without waiting for the next token check.

Current runtime state: root-epoch and branch cascade revocation with signed closure receipts is
implemented and covered by `tests/test_adversarial_cves.py` test 06. Emitting the CAEP
`session-revoked` event (SEP transmitter) is **pending runtime**; the field set above is the
contract it must satisfy.

## 3. Canonicalisation before comparison (RFC 8785 JCS)

Anything that is hashed or compared is first canonicalised:

- keys sorted by UTF-16 code units, no insignificant whitespace, `ensure_ascii=false`;
- `NaN` and `Infinity` are **not representable** — a document containing them fails closed instead
  of hashing to something;
- the same bytes are produced on every platform and locale, so a digest computed at approval time
  can be recomputed at execution time by a different process.

`params_digest = SHA-256(JCS({action, canonical_params, canonical_resource_uri, tool_name}))`
binds the whole tuple, so a parameter cannot be swapped for a tool with a compatible-looking name.

Implementation: `vestmd/jcs.py`. The request path currently parses JSON with a permissive decoder,
so a `NaN` in a request is rejected at digest time (a `400`) rather than as `decision: false` —
**pending runtime**: the decoder must reject `NaN`/`Infinity` at parse time and answer with the
dual-standard problem body (`schemas/contracts/problem.schema.json`).

## 4. Numbers: Invariant-Culture parsing or nothing

| Input | Required handling |
|---|---|
| `1.5`, `1,5` | Only the invariant form (`1.5`) is a number. `1,5` is either a string or a parse error — never 1.5. |
| `1,000.00`, `1.000,00` | Thousand separators are rejected unless the policy declares a format; ambiguity fails closed. |
| `NaN`, `Infinity`, `-Infinity`, `1e999` | Rejected before comparison. |
| `"12"` vs `12` | Schema mismatch is a denial (`decision: false`, `code: TYPE_MISMATCH`), not a coercion. |
| Very large bearings | Integer arithmetic with explicit overflow rejection; amounts in minor units. |

Rule: a comparison that cannot be made exactly under the parsed type is a **denial**
(`decision: false`), never a guess and never an exception that escapes as a `500`.

Current runtime state: numeric parameters are compared after guard normalisation; an explicit
Invariant-Culture parser with these rejection rules is **pending runtime**, required by this
contract.

## 5. Fail-Closed is the default everywhere

- Every seed policy declares `fail_mode: fail_closed` and the parser refuses a policy that does not
  (`vestmd/parser.py`).
- A guard that cannot evaluate its input denies.
- A store that cannot answer whether a token was revoked denies, and reports `UNKNOWN` upstream.
- An audit write that cannot be made fails the decision that would have produced it.

The only place a failure may be "open" is a documented operator override that itself requires an
owner-signed approval token and emits an audit event with `posture=override`.
