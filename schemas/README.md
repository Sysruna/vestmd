# Schemas — `vestmd`

All schemas here are **JSON Schema Draft 2020-12**, carry a `$id` pinned to an **immutable tag raw
URL** (never a branch, because a branch URL silently changes), and are versioned in the filename as
`<name>.v<MAJOR>.schema.json`. The shared, cross-product contracts live one directory up in
[`../contracts/`](../contracts/).

| Schema | What it describes | `$id` (pinned at `v0.2.0`) |
|---|---|---|
| [`vest.schema.json`](./vest.schema.json) | `VEST.md` policy frontmatter: risk tier, allowed/forbidden tools, guard rules, HITL quorum, compliance profile | `…/wgd85/vestmd/v0.2.0/schemas/vest.v1.schema.json` |
| [`audit_event.schema.json`](./audit_event.schema.json) | `vestmd.audit.v1` + IETF AIMS §11 audit event (7 required fields) | `…/wgd85/vestmd/v0.2.0/schemas/audit_event.v1.schema.json` |
| [`revocation_closure.schema.json`](./revocation_closure.schema.json) | Signed revocation closure receipt (`CLOSED` / `PARTIAL` / `FAILED` / `UNKNOWN` + barriers) | `…/wgd85/vestmd/v0.2.0/schemas/revocation_closure.v1.schema.json` |

Index at this tag (full URL):

- `https://raw.githubusercontent.com/wgd85/vestmd/v0.2.0/schemas/vest.v1.schema.json`
- `https://raw.githubusercontent.com/wgd85/vestmd/v0.2.0/schemas/audit_event.v1.schema.json`
- `https://raw.githubusercontent.com/wgd85/vestmd/v0.2.0/schemas/revocation_closure.v1.schema.json`

## Versioning

- A schema's `MAJOR` lives in the filename and in the `$id` path. It moves only on a breaking change.
- Envelope-level versioning (`schema_version: "MAJOR.MINOR"`) is defined by
  [`../contracts/schema-pin.schema.json`](../contracts/schema-pin.schema.json).
- A published `$id` is never reused for different content. New version → new filename → new `$id`.

## Changing a schema

Follow [`../contracts/README.md`](../contracts/README.md) §6 and [`../DISPUTES.md`](../DISPUTES.md).
A change to a schema that a consumer validates against is a **contract** change, even when the file
lives in this folder.

## Validating locally

```bash
pip install jsonschema
python3 - <<'PY'
import json, jsonschema, pathlib
for p in sorted(pathlib.Path("schemas").glob("*.schema.json")):
    jsonschema.Draft202012Validator.check_schema(json.loads(p.read_text()))
    print("ok", p.name)
PY
```
