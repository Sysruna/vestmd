# License texts

This directory holds the verbatim licence texts referenced by SPDX identifiers in this repository,
in the layout used by the [REUSE](https://reuse.software/) specification. Every file states its
licence with an `SPDX-License-Identifier:` line, and the texts below are the authoritative copies.

| SPDX identifier | Text | Applies to |
|---|---|---|
| `Apache-2.0` | [`Apache-2.0.txt`](./Apache-2.0.txt) | Engine (`vestmd/`), HTTP API, Lua scripts, JSON Schemas (`schemas/`, including `schemas/contracts/`), adversarial test vectors (`tests/`), repository documentation |
| `CC-BY-4.0` | [`CC-BY-4.0.txt`](./CC-BY-4.0.txt) | The seven seed `VEST.md` policy templates under `policies/`, when quoted or adapted as governance documentation |

Seed policy templates are dual-licensed: **`Apache-2.0 OR CC-BY-4.0`**. Choose Apache-2.0 when
compiling, bundling or embedding the policy rules into an engine, CI pipeline or commercial
product; choose CC-BY-4.0 when quoting or adapting the Markdown playbooks inside a handbook or
compliance document. See [`../LICENSE-POLICIES`](../LICENSE-POLICIES).

The root [`../LICENSE`](../LICENSE) file is the same Apache-2.0 text and is kept because GitHub and
downstream packagers read the licence from the repository root.

Third-party material is **not** vendored in this repository. Standards referenced by name (IETF
WIMSE/AIMS drafts, OpenID AuthZEN, OpenID CAEP, RFC 6750, RFC 8785, RFC 9449, RFC 9457,
JSON Schema 2020-12) remain the property of their publishers and are cited, not copied.
