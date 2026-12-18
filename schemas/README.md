# Schemas — `vestmd`

Two kinds of JSON Schema live under this folder.

* [`schemas/contracts/`](./contracts/) — the **shared lightweight contracts** of the standard: five
  Draft 2020-12 documents plus `contracts.lock.json`, shipped byte-identically by the six
  repositories and documented in [`../docs/CONTRACTS.md`](../docs/CONTRACTS.md). Their `$id` is a
  contract-versioned URI under `https://schemas.sysruna.com/contracts/0.2.2/`, **not** a raw URL of
  this repository.
* The files directly in this folder — **product schemas** of `vestmd`. They are Draft 2020-12, carry a
  `$id` pinned to an immutable tag raw URL (never a branch, because a branch URL silently changes),
  and are versioned in the filename as `<name>.schema.json`.

| Product schema | What it describes | `$id` (pinned at `v0.2.0`) |
|---|---|---|
| [`vest.schema.json`](./vest.schema.json) | `VEST.md` policy frontmatter: risk tier, allowed/forbidden tools, guard rules, HITL quorum, compliance profile | `…/Sysruna/vestmd/v0.2.0/schemas/vest.schema.json` |
| [`audit_event.schema.json`](./audit_event.schema.json) | `vestmd.audit.v1` + IETF AIMS §11 audit event (7 required fields) | `…/Sysruna/vestmd/v0.2.0/schemas/audit_event.schema.json` |
| [`revocation_closure.schema.json`](./revocation_closure.schema.json) | Signed revocation closure receipt (`CLOSED` / `PARTIAL` / `FAILED` / `UNKNOWN` + barriers) | `…/Sysruna/vestmd/v0.2.0/schemas/revocation_closure.schema.json` |

Index at this tag (full URL):

- `https://raw.githubusercontent.com/Sysruna/vestmd/v0.2.0/schemas/vest.schema.json`
- `https://raw.githubusercontent.com/Sysruna/vestmd/v0.2.0/schemas/audit_event.schema.json`
- `https://raw.githubusercontent.com/Sysruna/vestmd/v0.2.0/schemas/revocation_closure.schema.json`

## Shared contracts at a glance (`v0.2.2`)

| Contract | Bytes | `sha256` prefix |
|---|---|---|
| `schemas/contracts/identifier.schema.json` | 1329 | `e9075b28…` |
| `schemas/contracts/schema-pin.schema.json` | 1221 | `92320fc9…` |
| `schemas/contracts/authzen-decision.schema.json` | 1319 | `79dc5061…` |
| `schemas/contracts/problem.schema.json` | 1855 | `9100d00d…` |
| `schemas/contracts/receipt.schema.json` | 3322 | `f93a9137…` |

`contracts/contracts.lock.json` holds the full digests; `sha256sum schemas/contracts/*.schema.json`
must reproduce them. The lock also names two wire schemas shared by `syncdok` and `fromfive`
(`schemas/pulse.schema.json`, `schemas/claim.schema.json`); `vestmd` ships neither, and its check says
so instead of silently skipping:

## Versioning

- A product schema's version lives in its `$id` and in the filename; the `$id` points at the real file
  at an immutable tag, so it resolves.
- A shared contract's version lives in the `$id` path and in `contracts.lock.json`;
  envelope-level versioning (`schema_version: "MAJOR.MINOR"`) is defined by
  [`contracts/schema-pin.schema.json`](./contracts/schema-pin.schema.json).
- A published `$id` is never reused for different content. A breaking change gets a new version in the
  path and a new file.

## Changing a schema

Follow [`../docs/CONTRACTS.md`](../docs/CONTRACTS.md) §6 and [`../DISPUTES.md`](../DISPUTES.md).
A change to a shared contract is a change to all six repositories; a change to a product schema that a
consumer validates against is a **contract** change too, even when the file lives in this folder.

## Validating locally

```bash
pip install jsonschema
python3 - <<'PY'
import json, jsonschema, pathlib
for p in sorted(pathlib.Path("schemas").glob("*.schema.json")) + \
         sorted(pathlib.Path("schemas/contracts").glob("*.schema.json")):
    jsonschema.Draft202012Validator.check_schema(json.loads(p.read_text()))
    print("ok", p.name)
PY
```
