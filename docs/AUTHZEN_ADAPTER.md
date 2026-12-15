# OpenID AuthZEN 1.0 Adapter, Discovery and Step-Up Contract (`v0.2.2`)

`vestmd` exposes a drop-in policy decision point (PDP) at `POST /access/v1/evaluation` next to its
native `POST /v1/vest/check`. This document is the normative contract for that adapter: what a
caller may rely on, what is forbidden, and which parts of it the current runtime already implements.

Contract artefacts: [`schemas/contracts/authzen-decision.schema.json`](../schemas/contracts/authzen-decision.schema.json)
(decision body), [`schemas/contracts/problem.schema.json`](../schemas/contracts/problem.schema.json) (RFC 9457
problem body), [`schemas/contracts/receipt.schema.json`](../schemas/contracts/receipt.schema.json) (decision
receipt). The whole set and its digests are in [`docs/CONTRACTS.md`](./CONTRACTS.md).

## 1. A denial is not an error

| Situation | Status | Body | Caller action |
|---|---|---|---|
| Authorised | `200` | `{"decision": true, "context": {...}}` | proceed |
| Evaluated and denied | `200` | `{"decision": false, "context": {...}}` | stop; do not retry the same request |
| Approval missing | `200` | `{"decision": false, "context": {"code": "HITL_REQUIRED", ...}}` | obtain owner approval, then re-evaluate with the approval token |
| Token missing, malformed, expired, wrong audience | `401` | RFC 9457 `application/problem+json` + `WWW-Authenticate: DPoP ...` (RFC 6750) | re-issue the token |
| Caller blocked by transport policy (not a policy evaluation) | `403` | RFC 9457 problem | no retry |
| Handler fault | `500` | RFC 9457 problem, `retryable: true` | bounded retry, then alert |

Rules:

- **R1.** `HTTP 403` must never be used to express a policy denial. A denial is a *successful*
  evaluation with a negative answer.
- **R2.** A problem response carries `type`, `title`, `status`, `detail`, `retryable`, `trace_id`.
  `trace_id` matches the audit record so a log line and a refusal can be joined.
- **R3.** `retryable: false` on `401`/`403` is what tells an autonomous caller to stop and inform its
  owner rather than poll.
- **R4.** The two body shapes are mutually exclusive and live in two contracts:
  `authzen-decision.schema.json` closes the decision body (`additionalProperties: false`), so a
  `decision` body carrying `status` is invalid, and `problem.schema.json` refuses a `status` below
  `400`. CI enforces both with negative controls.

## 2. Request and response mapping

`POST /access/v1/evaluation`

```json
{
  "subject":  {"type": "agent", "id": "<vest+jwt sub>"},
  "resource": {"type": "urn:x-sysruna:tool:repo/pull-request@0.1.0", "id": "repo.pull_request.create"},
  "action":   {"name": "invoke"},
  "context":  {
    "params": {...},
    "canonical_resource_uri": "urn:resource:...",
    "live_context_state_hash": "...",
    "hitl_approval_token": "<owner-signed approval token>",
    "htm": "POST",
    "htu": "https://pdp.example/v1/git/pulls"
  }
}
```

`resource.type` is a shared-identifier URN and carries its `@MAJOR.MINOR.PATCH` suffix, as
`schemas/contracts/identifier.schema.json` requires: a URN without a version is not an identifier of
anything in particular. The kinds a caller may use are the 14 in that contract (`contract`, `schema`,
`policy`, `tool`, `receipt`, `event`, `role`, `overlay`, `api`, `catalog`, `task`, `agent`, `owner`,
`adapter`), and `<namespace>` may be a reverse-domain label (`com.stripe/rest`) when the tool belongs
to a third-party product. The seed-policy role mapping in `policies/*.vest.md` uses `rolemd`'s own role
identifiers (`urn:rolemd:global:<code>:<slug>`), which are a different namespace: they identify a role
in `rolemd`, not an artefact under the shared `urn:x-sysruna:` grammar.

| AuthZEN member | `vestmd` binding |
|---|---|
| `subject` | `vest+jwt` `sub` (and `delegated_user_id`) — the token decides, not the body |
| `resource` | `resource.id` = tool name; `resource.type` = canonical resource URI |
| `action` | `action.name`; `invoke` is the default |
| `context` | parameter bag, live state witness, HITL approval token, DPoP `htm`/`htu` |
| response `decision` | `true` only for `ALLOW` |
| response `context` | `vest_decision`, `code`, `reason`, `quorum`, `params_digest`, `state_witness_fields` |

The **credential is the token, never the body**: a caller cannot widen its own authority by
describing itself differently in `subject`.

### MCP 2026-07-28 headers

`Mcp-Method` and `Mcp-Name` are read for pre-body routing and for the audit record. They never
widen authority: the tool allow-list is still resolved from the policy bound to the token, and a
header that disagrees with the body is a denial (`TOOL_FORBIDDEN`), not an override.

## 3. Step-Up approvals cannot be asserted by the PEP (AuthZEN bounded grants, issue #521)

The anti-pattern, which this project forbids outright:

```json
{"context": {"approved": true}}      // ← forbidden: a PEP declaring its own approval
```

A policy enforcement point (PEP) that can set `approved: true` can approve itself. Therefore:

1. **No boolean approval flag exists** in any request body, header or context member. `approved`,
   `is_approved`, `skip_hitl` and equivalents are rejected as unknown context members.
2. Approval is an **owner-signed approval token** (`typ: "vest-hitl+jwt"`), issued out of band by
   the owner's approver key, binding:
   - `vest_jti` — the session token it belongs to (a token for another session is
     `HITL_JTI_MISMATCH`),
   - `params_digest` — RFC 8785 SHA-256 over `(tool_name, action, canonical_resource_uri, params)`
     (a mismatch is `HITL_PARAM_SUBSTITUTION`),
   - `context_state_hash` — the live state witness at approval time (drift is
     `CONTEXT_STATE_DRIFTED`, reported as `409 Conflict`),
   - `approver_id` — distinct approvers are counted, so one approver cannot fill a quorum of two
     (`HITL_QUORUM_NOT_MET`),
   - single use — the approval `jti` is consumed atomically (`HITL_REPLAY_DETECTED` on replay).
3. The PDP **re-evaluates** the whole request with the approval attached. The requested scope must
   still be allowed by the policy; an approval grants *permission to proceed*, never new authority.
   A policy change after approval takes effect at re-evaluation, and a `SUPERCEDE` invalidates prior
   approvals bound to the superseded parameters.
4. Where an approval requires several people, the quorum is enforced on **distinct** `approver_id`
   values, and the audit event records the quorum, not just the outcome.

## 4. Discovery: `GET /.well-known/authzen-configuration`

A caller must be able to find the PDP and its endpoints without being configured with them. OpenID
AuthZEN 1.0 §9 makes that a metadata document at the well-known URI defined by RFC 8615: take the
**PDP identifier** (an `https` URL with no query and no fragment), and insert
`/.well-known/authzen-configuration` between the host and any path it has.

| PDP identifier | Metadata URL |
|---|---|
| `https://pdp.example.com` | `https://pdp.example.com/.well-known/authzen-configuration` |
| `https://pdp.example.com/tenant1` | `https://pdp.example.com/.well-known/authzen-configuration/tenant1` |

### 4.1 Request

```http
GET /.well-known/authzen-configuration HTTP/1.1
Host: pdp.example.com
Accept: application/json
```

Discovery is **unauthenticated**: no bearer token, no DPoP proof, no `Mcp-*` header. A PDP that
requires a credential to describe itself cannot be discovered, which is the point of the document.
The response may be cached per the PDP's own `Cache-Control`; a caller holding a cached document must
re-fetch when an evaluation fails the `policy_decision_point` identity check (D1).

### 4.2 Response

`200 OK`, `Content-Type: application/json` (a `charset` parameter is allowed), body is a JSON object.

```json
{
  "policy_decision_point": "https://pdp.example.com",
  "access_evaluation_endpoint": "https://pdp.example.com/access/v1/evaluation"
}
```

| Member | Requirement | `vestmd` binding |
|---|---|---|
| `policy_decision_point` | **required** — `https` URL, no query, no fragment | the deployment's public base URL. Behind an L7 credential proxy this is the proxy's public URL, never the loopback bind address. |
| `access_evaluation_endpoint` | **required** — `https` URL | `<policy_decision_point>/access/v1/evaluation` (§2) |
| `access_evaluations_endpoint` | optional | **omitted** — the batch Access Evaluations API is not implemented, and the absence of a member is how a PEP learns the PDP cannot serve that API |
| `search_subject_endpoint`, `search_action_endpoint`, `search_resource_endpoint` | optional | **omitted**, same rule as above |
| `capabilities` | optional — array of **IANA-registered** capability URNs | **omitted** in `v0.2.2`: `urn:x-sysruna:…` is an experimental namespace that is not in the IANA AuthZEN registry, so publishing it here would advertise a capability a conformant PEP must ignore |
| `signed_metadata` | optional — a JWS-signed JWT whose claims are metadata parameters, with `iss` | not published in `v0.2.2`; a deployment that publishes one signs with the key set already served at `GET /.well-known/jwks.json`, and its values take precedence over the plain members |

Rules a caller applies to the document:

- **D1.** `policy_decision_point` **must be identical** to the identifier the well-known URL was
  derived from. On a mismatch the document **must not be used** (PDP mix-up defence).
- **D2.** Members the caller does not understand are ignored; an unknown member is not an error.
- **D3.** A member with no value is **omitted**, never `null`, `""`, `[]` or `{}`. A document carrying
  an empty value is malformed for a strict reader.
- **D4.** `signed_metadata`, when present, wins over the corresponding plain members; a signature that
  does not verify against the PDP's published keys is an error, not a fallback to the plain members.
- **D5.** Discovery never grants authority. Finding an endpoint does not authorise a call to it; the
  credential is still the `vest+jwt` + DPoP pair (§2) and the policy bound to it.

**Conformance status (`v0.2.2`): LOCKED.** `vestmd/server.py` routes `/health`, `/v1/*`,
`/access/v1/evaluation` and `/.well-known/jwks.json`; it has no `/.well-known/authzen-configuration`
route yet, and the PDP identifier is not deployment configuration yet. This section is the contract the
runtime owner implements against; no runtime module changed in this release.

## 5. Conformance status (`v0.2.2`)

| Requirement | Status | Evidence |
|---|---|---|
| Denial as `200` + `decision: false` on `/access/v1/evaluation` | **implemented** | `vestmd/server.py` (AuthZEN branch), `tests/test_api_and_authzen.py` |
| `200` for `REQUIRE_HITL` with `context.code = HITL_REQUIRED` | **implemented** | `vestmd/engine.py` step-up branch |
| Owner approval token + PDP re-evaluation (no `approved` flag) | **implemented** (token path); flag rejection is structural — no flag member is read anywhere | `vestmd/engine.py`, `tests/test_adversarial_cves.py` test 07/09 |
| Quorum on distinct approvers, single-use consumption | **implemented** | `vestmd/engine.py`, `vestmd/lua/hitl_consume.lua` |
| RFC 9457 problem bodies with `retryable` + `trace_id` | **pending runtime** | today `/v1/vest/check` returns `403` with `{"ok": false, "error": ...}` and the AuthZEN adapter always answers `200`; the target bodies are fixed by `schemas/contracts/problem.schema.json` |
| `GET /.well-known/authzen-configuration` discovery document | **locked** (§4) — no route exists yet | contract only |
| `WWW-Authenticate` (RFC 6750) on `401` | **pending runtime** | no `401` path exists yet |
| `409` for state drift | **implemented** (`http_status=409`), body not yet problem+json | `vestmd/engine.py` |

"Pending runtime" work belongs to the runtime owner (CLI/implementation) and is not implemented in
the `v0.2.2` documentation release on purpose: this tag locks the contract so the runtime can be
written against it.

## 6. Tests that guard this contract

| Test | Guards |
|---|---|
| `tests/test_api_and_authzen.py` | full HTTP lifecycle, MCP headers, AuthZEN adapter shape |
| `tests/test_adversarial_cves.py` test 07 | JCS parameter substitution, TOCTOU drift, single-use replay |
| `tests/test_adversarial_cves.py` test 09 | quorum of 2 distinct approvers, `SUPERCEDE` |
| `.github/workflows/contracts.yml` negative controls | decision and problem shapes cannot be mixed, and a receipt cannot carry a non-UTC time |
