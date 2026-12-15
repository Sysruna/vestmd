# Shared Lightweight Contracts (`v0.2.0`)

Zero-dependency contracts shared by [`vestmd` (`VEST.md`)](https://github.com/wgd85/vestmd) and
[`FromFive` (`fromfive`)](https://github.com/wgd85/fromfive).

There is no SDK and no package to install. A consumer resolves a contract by URN, verifies its
SHA-256 digest, reads the JSON Schema, and speaks the wire format. That is the whole coupling.
A product that links these repositories must keep running when this folder is deleted; a product
that consumes the contracts must keep working when the other product changes.

## 1. Normative rules

| # | Rule | Why |
|---|---|---|
| R1 | **Forced runtime dependencies: 0.** Only documents and JSON Schemas are shared. | Standalone-First: either product installs and runs alone. |
| R2 | Every shared artefact has a **URN + `sha256:` digest** (`identifier.schema.json`). | A URN alone cannot be trusted; a digest makes the resolved bytes verifiable. |
| R3 | Schemas are **JSON Schema Draft 2020-12**, carry `schema_version: "MAJOR.MINOR"`, and are pinned to a **tag raw URL**, never a branch. | A branch URL silently changes; a tag URL is immutable. |
| R4 | **Dual standard errors.** A policy denial is `HTTP 200` with `{"decision": false}` (OpenID AuthZEN 1.0). `401`/`403` are reserved for transport and authentication failures and carry RFC 9457 `application/problem+json`; a `401` also sends an RFC 6750 `WWW-Authenticate` challenge (`error.schema.json`). | A denial is a successful evaluation, not a transport fault. Mixing the two makes callers retry, escalate, and mis-report. |
| R5 | **Receipts are optional but shaped.** Execution, decision and settlement events may emit one common envelope (`receipt.schema.json`). | Auditors compare receipts across products without adopting a SaaS. |
| R6 | Numeric and monetary comparison uses an **Invariant-Culture** decimal parse, and anything unparsable **fails closed**. | `1,5` and `1.5` must never decide a permission. |

## 2. The four contracts

| File | URN | Pins | Schema version |
|---|---|---|---|
| [`identifier.schema.json`](./identifier.schema.json) | `urn:x-sysruna:schema:shared/identifier@0.2.0` | URN grammar + `sha256:` integrity digest (+ optional media type, pinned raw URL) | 0.2 |
| [`schema-pin.schema.json`](./schema-pin.schema.json) | `urn:x-sysruna:schema:shared/schema-pin@0.2.0` | `schema_version` MAJOR.MINOR, URN, digest, tag-pinned raw URL, Draft 2020-12 | 0.2 |
| [`error.schema.json`](./error.schema.json) | `urn:x-sysruna:schema:shared/dual-error@0.2.0` | AuthZEN 1.0 decision envelope **or** RFC 9457 problem (`type`, `title`, `status`, `detail`, `retryable`, `trace_id`) | 0.2 |
| [`receipt.schema.json`](./receipt.schema.json) | `urn:x-sysruna:schema:shared/receipt@0.2.0` | Common receipt envelope for execution / decision / settlement | 0.2 |

`contracts.lock.json` pins the digest of each schema. It is **identical in both repositories** and
is the only file a consumer needs in order to notice that a contract moved.

## 3. Identifier, digest and why the two repos agree

```
urn:x-sysruna:<kind>:<namespace>/<name>@<MAJOR>.<MINOR>.<PATCH>
       ^^^^^^^^^ kind = contract | schema | policy | tool | receipt | event
```

* `<namespace>` and `<name>` are lowercase, digits, `-`, `_`, `.`.
* The version is the **contract version**, not the product version.
* `x-` marks an experimental, non-registered namespace: nothing resolves it over DNS, and no
  network lookup is required to use it.

**Contract identity digest.** `$id` differs per repository (each pin points at its own raw URL), so
a byte digest of the whole file would differ too. The identity digest is therefore:

```
digest = sha256(JCS(document without the "$id" member))
```

RFC 8785 (JCS) is used here for the same reason it is used for HITL binding: sorted keys, compact
separators, no locale, no `NaN`. Verified with:

```bash
python3 -c "import hashlib,json,sys; d=json.load(open(sys.argv[1])); d.pop('\$id');\
print('sha256:'+hashlib.sha256(json.dumps(d,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode()).hexdigest())" \
  contracts/receipt.schema.json
```

Because `$id` is excluded, the four digests in `contracts.lock.json` are the same in `vestmd` and in
`FromFive`. A diff of the two lock files that is not empty is a contract break, and CI fails on it.

## 4. Decision vs error — the one table to get right

| Situation | HTTP status | Body | Retry |
|---|---|---|---|
| Policy evaluated, allowed | `200` | `{"decision": true, ...}` | n/a |
| Policy evaluated, denied | `200` | `{"decision": false, ...}` | never retry as-is |
| Step-up approval required | `200` | `{"decision": false, "context": {"code": "HITL_REQUIRED", ...}}` | after approval token + re-evaluation |
| Missing / expired / bad token | `401` | RFC 9457 problem, `retryable: false`, + `WWW-Authenticate` (RFC 6750) | re-issue, do not blind-retry |
| Token valid, caller not permitted by transport policy | `403` | RFC 9457 problem, `retryable: false` | no |
| Upstream throttled / unavailable | `429` / `503` | RFC 9457 problem, `retryable: true` | `Retry-After` + exponential backoff |
| Handler fault | `500` | RFC 9457 problem, `retryable: true` | bounded retry, then alert the owner |

`{"decision": false}` with a `status` member is invalid: the two shapes are mutually exclusive
(`oneOf`), and the negative controls in CI enforce that.

## 5. Receipt envelope

Required in every receipt: `receipt_version` (`"0.2"`), `receipt_id`, `receipt_type`
(`execution` | `decision` | `settlement`), `contract` (URN + digest of the deciding contract),
`issued_at` (RFC 3339, `Z` only), `issuer`, `subject`, `payload_digest` (SHA-256 over the JCS form
of the payload), `trace_id`.

Conditional: a `decision` receipt requires `decision`
(`allow` | `deny` | `require_hitl` | `unknown`); a `settlement` receipt requires `counters`.
`signature` (`alg` | `kid` | `value`) is optional and signs the JCS-canonical envelope.

See [`examples/receipt-decision.example.json`](./examples/receipt-decision.example.json).

## 6. Changing a contract

1. Open an issue in `vestmd` (the contract index owner) describing the change and whether it is
   additive (**MINOR**) or breaking (**MAJOR**). See `DISPUTES.md` for how a disagreement is settled.
2. Land the change in **both** repositories in the same release window, with the same content
   except `$id`, and regenerate `contracts.lock.json` in both.
3. A **published tag is never rewritten.** A change means a new version, a new URN suffix, and a new
   pinned URL; the old tag keeps serving the old bytes.
4. `schema_version` in the document and the URN suffix move together.

## 7. Verification

CI runs `.github/workflows/contracts.yml` on every push and pull request:

* every schema is Draft 2020-12 with a tag-pinned `$id` in this repository;
* every digest recomputed from the file equals `contracts.lock.json`;
* every file in `examples/` validates against its schema;
* the negative controls (a denial carrying an HTTP status, a problem missing `retryable`,
  a receipt with a non-UTC timestamp, a URN missing its patch version) are rejected.

Locally, with `pip install jsonschema`, the same checks run through the workflow's step; the
examples can be checked with any Draft 2020-12 validator, for instance:

```bash
pip install jsonschema
python3 - <<'PY'
import json, jsonschema, pathlib
c = pathlib.Path("contracts")
s = json.loads((c/"receipt.schema.json").read_text())
e = json.loads((c/"examples/receipt-decision.example.json").read_text())
jsonschema.Draft202012Validator(s).validate(e)
print("receipt example OK")
PY
```
