# Shared Lightweight Contracts (`v0.2.2`)

Zero-dependency contracts shared byte-identically by the six repositories
[`vestmd`](https://github.com/Sysruna/vestmd), [`fromfive`](https://github.com/Sysruna/fromfive),
[`rolemd`](https://github.com/Sysruna/rolemd), [`agentapis`](https://github.com/Sysruna/agentapis),
[`syncdok`](https://github.com/Sysruna/syncdok) and [`vroker`](https://github.com/Sysruna/vroker).
The contract files are not authored here: this repository ships the release copy of a single
standard, and every consumer compares its copy against `schemas/contracts/contracts.lock.json`.

There is no SDK and no package to install. A consumer resolves a contract by `$id` or URN,
verifies its SHA-256 digest, reads the JSON Schema, and speaks the wire format. That is the whole
coupling. A product that links these repositories must keep running when this folder is deleted; a
product that consumes the contracts must keep working when another product changes.

## 1. Normative rules

| # | Rule | Why |
|---|---|---|
| R1 | **Forced runtime dependencies: 0.** Only documents and JSON Schemas are shared. | Standalone-First: every product installs and runs alone. |
| R2 | Every shared artefact has a **URN + `sha256:` digest** (`identifier.schema.json`). | A URN alone cannot be trusted; a digest makes the resolved bytes verifiable. |
| R3 | Schemas are **JSON Schema Draft 2020-12** and carry a **contract-versioned `$id`** under `https://schemas.sysruna.com/contracts/<contract-version>/`. The URN suffix carries the semantic version (`@MAJOR.MINOR.PATCH`); `schema-pin.schema.json` pins the `MAJOR.MINOR` envelope. | One `$id` per contract for all six products means the same document resolves to the same URL everywhere, and a version bump is visible in the path. |
| R4 | **Decision and error are separate contracts.** `authzen-decision.schema.json` is the OpenID AuthZEN 1.0 body: a denial is `HTTP 200` with `{"decision": false}`. `problem.schema.json` is the RFC 9457 `application/problem+json` body (`type`, `title`, `status`, `retryable`, `trace_id`) with RFC 9457 §3.2 extension members allowed, and an RFC 6750 `WWW-Authenticate` challenge on `401`. | A denial is a successful evaluation, not a transport fault. One `oneOf` file made both shapes look like one thing; two files make the boundary explicit. |
| R5 | **Receipts are optional but shaped.** Execution, decision, settlement, sync and revocation-closure events share one envelope (`receipt.schema.json`). | Auditors compare receipts across products without adopting a SaaS. |
| R6 | Numeric and monetary comparison uses an **Invariant-Culture** decimal parse, and anything unparsable **fails closed**. | `1,5` and `1.5` must never decide a permission. |

## 2. The five contracts and the lock

| File | `$id` (contract version `0.2.2`) | Pins |
|---|---|---|
| [`identifier.schema.json`](../schemas/contracts/identifier.schema.json) | `…/contracts/0.2.2/identifier.schema.json` | URN grammar (14 kinds incl. `role` / `overlay` / `api` / `catalog` / `task` / `agent` / `owner` / `adapter`, reverse-domain namespaces, pre-release and build suffixes) + `sha256:` integrity digest + optional pinned URLs and `enforcement` |
| [`schema-pin.schema.json`](../schemas/contracts/schema-pin.schema.json) | `…/contracts/0.2.2/schema-pin.schema.json` | `schema_version` `MAJOR.MINOR`, URN, digest, pinned URL, `rfc8785-jcs` canonicalisation |
| [`authzen-decision.schema.json`](../schemas/contracts/authzen-decision.schema.json) | `…/contracts/0.2.2/authzen-decision.schema.json` | AuthZEN 1.0 decision body: `decision` boolean + optional `context` (`reason`, `policy_urn`, `policy_digest`, `step_up_required`, `trace_id`) |
| [`problem.schema.json`](../schemas/contracts/problem.schema.json) | `…/contracts/0.2.2/problem.schema.json` | RFC 9457 problem body: `type`, `title`, `status` (400–599), `retryable`, `trace_id`, `retry_after_sec`, `tos_tier`, `alternative_api_urn`, `invalid_params`; extension members allowed |
| [`receipt.schema.json`](../schemas/contracts/receipt.schema.json) | `…/contracts/0.2.2/receipt.schema.json` | Common receipt envelope for `execution` / `decision` / `settlement` / `sync` / `revocation`; `receipt_version` is `"0.2.2"` |

(`…` abbreviates `https://schemas.sysruna.com`, the `$id` host written into every one of the five files. The `$id` is the same in all six repositories, which is what makes the bytes comparable.)

`schemas/contracts/contracts.lock.json` is the single lock file for the whole standard. It records,
for each contract, the **SHA-256 of the exact bytes shipped** (plus the byte count and `$id`), and it
lists the wire schemas that two or more products share under `wire_schemas`
(`schemas/pulse.schema.json` and `schemas/claim.schema.json`, shared by `syncdok` and `fromfive`);
`vestmd` ships neither of those two and skips them in its own check.

```bash
sha256sum schemas/contracts/*.schema.json            # must equal the "sha256" of each lock entry
python3 -c "import json;print(json.load(open('schemas/contracts/contracts.lock.json'))['lock_version'])"
```

The lock is byte-identical in all six repositories. A non-empty diff between two copies is a contract
break, and CI fails on it.

## 3. Identifier, digest and why the repositories agree

```
urn:x-sysruna:<kind>:<namespace>/<name>@<MAJOR>.<MINOR>.<PATCH>[-<prerelease>][+<build>]
       ^^^^^^^^^ kind = contract | schema | policy | tool | receipt | event
                       | role | overlay | api | catalog | task
                       | agent | owner | adapter
```

* `<namespace>` and `<name>` are lowercase letters, digits, `-`, `_`, `.`. A namespace may be a
  reverse-domain label (`com.stripe/rest`), which is why the dot is allowed there; the leading
  character is still `[a-z0-9]`, so a namespace cannot start with a separator.
* The 14 kinds are closed: `agent`, `owner` and `adapter` were added in contract version `0.2.2`
  so that an agent identity, an accountable owner and a third-party API adapter each have a kind of
  their own instead of borrowing `role` or `api`.
* The version is the **contract version**, not the product version. A pre-release suffix
  (`@0.3.0-rc.1`) is allowed for a contract under review; `MAJOR.MINOR.PATCH` alone means released.
* `x-` marks an experimental, non-registered namespace: nothing resolves it over DNS, and no network
  lookup is required to use it.
* `pinned_url` / `pinned_raw_url` accept any `https://` URL, so a consumer may mirror a contract and
  still identify it by URN + digest.

**Identity digest.** Because a single `$id` now serves all six products, the digest is simply the
SHA-256 of the file bytes, exactly as committed and as recorded in `contracts.lock.json`:

```
digest = "sha256:" + hex(sha256(bytes of the contract file))
```

Nothing is re-canonicalised for the digest, so a lock entry can be checked with `sha256sum` — the
command a security reviewer runs by hand. RFC 8785 (JCS) remains the canonicalisation rule wherever a
*document* is digested (HITL binding, `payload_digest`, settlement counters).

## 4. Decision vs error — the one table to get right

| Situation | HTTP status | Body | Retry |
|---|---|---|---|
| Policy evaluated, allowed | `200` | `{"decision": true, "context": {...}}` | n/a |
| Policy evaluated, denied | `200` | `{"decision": false, "context": {...}}` | never retry as-is |
| Step-up approval required | `200` | `{"decision": false, "context": {"step_up_required": true, ...}}` | after approval token + re-evaluation |
| Missing / expired / bad token | `401` | RFC 9457 problem, `retryable: false`, + `WWW-Authenticate` (RFC 6750) | re-issue, do not blind-retry |
| Token valid, caller not permitted by transport policy | `403` | RFC 9457 problem, `retryable: false` | no |
| Terms-of-service tier moved | `403` | RFC 9457 problem with `tos_tier` and `alternative_api_urn` | no; tell the owner |
| Upstream throttled / unavailable | `429` / `503` | RFC 9457 problem, `retryable: true`, `retry_after_sec` | `Retry-After` + exponential backoff |
| Handler fault | `500` | RFC 9457 problem, `retryable: true` | bounded retry, then alert the owner |

A `decision` body carrying a `status` member is invalid, and so is a problem body below `400`:
`authzen-decision.schema.json` and `problem.schema.json` each close their own shape
(`additionalProperties: false` on the decision body) and CI enforces both with negative controls.

## 5. Receipt envelope

Required in every receipt: `receipt_version` (`"0.2.2"`), `receipt_id` (≤128), `receipt_type`
(`execution` | `decision` | `settlement` | `sync` | `revocation`), `issued_at` (RFC 3339, `Z` only),
`actor_urn`, `outcome`, `payload_digest` (SHA-256 over the JCS form of the payload).

Conditional and optional members:

- `outcome` is `ok` | `denied` | `failed` | `closed` | `partial` | `unknown` — the last three are what a
  revocation-closure and settlement record need, so a cascade that could not reach every holder is
  reported as `partial`, never as `ok`.
- `target_urn`, `policy_urn`, `policy_digest` bind a decision to what it decided about.
- `prev_receipt_digest` chains a closure to the receipt it closes; `trace_id` and `span_id` join the
  receipt to the audit line of the hop that produced it.
- `counters` (integer / string / boolean values) carry settlement totals.
- `signature` (`alg` | `kid` | `jws`) is optional and signs the JCS-canonical envelope.

## 6. Changing a contract

1. Open an issue in `vestmd` (the contract index owner) describing the change and whether it is
   additive (**MINOR**) or breaking (**MAJOR**). `DISPUTES.md` says how a disagreement is settled.
2. Prepare the new bytes for **all six** repositories in the same release window. The files are
   identical everywhere — no per-repository `$id`, no per-repository lock — and every consumer
   regenerates nothing: it copies the new bytes and the new `contracts.lock.json`.
3. A **published tag is never rewritten.** A change means a new contract version, a new `$id` path and
   new URN suffixes; the old tag keeps serving the old bytes.
4. `lock_version`, the `$id` path, the `const`/`pattern` versions inside the documents and the URN
   suffix move together. A file whose bytes change while `contracts.lock.json` still lists the old
   digest is a failed release, not a hotfix.
5. A repository that cannot move in the same window keeps its old copy **and says so** in its own
   CHANGELOG; it must not edit the shared bytes to fit its locale.

## 7. Verification

CI runs `.github/workflows/contracts.yml` on every push and pull request:

* every file named in the lock is present, is JSON Schema Draft 2020-12, is a valid schema, and its
  `$id` sits under `https://schemas.sysruna.com/contracts/<lock_version>/`;
* the SHA-256 and byte count recomputed from the file equal the lock entry — byte identity, not
  "looks the same";
* `lock_version` equals the contract version in the lock and in the shipped filenames' `$id` path;
* the negative controls are rejected (a denial carrying an HTTP status, a decision that is not a
  boolean, a problem body with a `2xx` status or a missing `retryable`, a receipt with a non-UTC
  timestamp, an outcome outside the enum or the previous `0.2.1` version, an identifier URN without
  a patch version or with an unregistered kind or an uppercase namespace, a `schema-pin` whose
  version is not `MAJOR.MINOR`);
* the positive controls are accepted, including one URN for each of the `agent`, `owner` and
  `adapter` kinds and a reverse-domain namespace;
* when `schemas/pulse.schema.json` is shipped by this repository, its bytes and digest are verified
  against the `wire_schemas` entry of the same lock.

Locally, with `pip install jsonschema`, the same checks run through the workflow's step. The digest
check alone needs no Python:

```bash
cd "$(git rev-parse --show-toplevel)"
for f in schemas/contracts/*.schema.json; do sha256sum "$f"; done
```
