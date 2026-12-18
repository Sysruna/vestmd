# P0 Conformance Status — `v0.2.2`

Scope of this tag: the P0 audit items of `P0_AUDIT_SPEC_v0.2.md` are **locked as documents,
schemas and governance**. Runtime code is owned separately (implementation/CLI owner) and is
deliberately untouched by this release, so every item below states which side of that line it is on.

`v0.2.2` is a mini patch on top of the `v0.2.1` hotfix: no requirement was dropped, and the shared
contracts moved one contract version (`0.2.2`) while staying byte-identical across the six
repositories that publish them. The set gained the `agent` / `owner` / `adapter` URN kinds and
reverse-domain namespaces in `identifier.schema.json`, `receipt_version` moved to `"0.2.2"`, and the
lock now also names the `schemas/claim.schema.json` lease contract shared by `syncdok` and `fromfive`
(`vestmd` ships neither wire schema).

Legend: **DONE** = implemented and testable in this repository · **LOCKED** = contract/document
written and pinned here, runtime not yet written against it · **GAP** = required by the spec and
missing on both sides.

## 1. Documentation, schema and governance (this release) — 100%

| # | P0 requirement | Status | Artefact |
|---|---|---|---|
| G1 | Five shared lightweight contracts (zero runtime dependencies) | **DONE** | `schemas/contracts/` — identifier, schema-pin, authzen-decision, problem, receipt, plus `contracts.lock.json` |
| G2 | `urn:x-sysruna:<kind>:<namespace>/<name>@<semver>` + `sha256:<hex>` | **DONE** | `schemas/contracts/identifier.schema.json` (14 kinds, reverse-domain namespaces), `docs/CONTRACTS.md` §3 |
| G3 | JSON Schema Draft 2020-12 + `schema_version` MAJOR.MINOR + versioned `$id` | **DONE** | `schemas/contracts/schema-pin.schema.json`; every contract `$id` under `https://schemas.sysruna.com/contracts/0.2.2/` |
| G4 | Dual standard error contract (AuthZEN `200`/decision vs RFC 9457 + RFC 6750) | **DONE** (contract) | `schemas/contracts/authzen-decision.schema.json` + `problem.schema.json`, `docs/AUTHZEN_ADAPTER.md` §1 |
| G5 | Common receipt envelope (execution / decision / settlement / sync / revocation) | **DONE** (contract) | `schemas/contracts/receipt.schema.json` (`outcome: closed\|partial\|unknown`, `prev_receipt_digest`, `span_id`) |
| G6 | `LICENSES/` with verbatim Apache-2.0 and CC-BY-4.0 texts | **DONE** | `LICENSES/`, `LICENSES/README.md` |
| G7 | `NOTICE` | **DONE** | `NOTICE` |
| G8 | `CONTRIBUTING.md` — DCO 1.1, contract change policy, zero-dependency rule | **DONE** | `CONTRIBUTING.md` |
| G9 | `DISPUTES.md` — dispute and decision record | **DONE** | `DISPUTES.md`, `docs/decisions/` |
| G10 | DCO 1.1 check on every commit of a push/PR | **DONE** | `.github/workflows/dco.yml` |
| G11 | Contracts verified in CI (draft, `$id`, byte digest, negative controls) | **DONE** | `.github/workflows/contracts.yml` |
| G12 | OIDC Trusted Publishers, no long-lived publish token, manual release approval | **DONE** (policy) | `docs/RELEASING.md` |
| G13 | README contract index and GitHub Topics aligned | **DONE** | `README.md` §Shared lightweight contracts |
| G14 | AuthZEN 1.0 PDP discovery contract (`GET /.well-known/authzen-configuration`) | **DONE** (contract) | `docs/AUTHZEN_ADAPTER.md` §4 |
| G15 | REUSE/SPDX coverage for files that cannot carry a header | **DONE** | `.reuse/dep5`, `LICENSES/` |
| G16 | `rolemd` `v0.2.0` seed-policy mapping — 16 of 16 base roles | **DONE** | `policies/vest-infra-k8s-readonly-triage.vest.md` (`read-only-infra-auditor`), `tests/test_rolemd_crosscheck.py` |
| G17 | `v0.2.2` annotated tag | **DONE** | release tag `v0.2.2` |

## 2. Protocol and engine items

| # | P0 requirement | Status | Where |
|---|---|---|---|
| P1 | Denial is `HTTP 200` + `{"decision": false}` on the AuthZEN adapter | **DONE** | `vestmd/server.py`, `tests/test_api_and_authzen.py` |
| P2 | `401`/`403` only for transport/authentication, with RFC 9457 problem + RFC 6750 challenge | **LOCKED** | target shape `schemas/contracts/problem.schema.json`; runtime still returns `403 {"ok": false, "error": ...}` on `/v1/vest/check` |
| P3 | PEP cannot assert `approved: true` | **DONE** | no code path reads an approval flag; approval travels only as an owner-signed `vest-hitl+jwt` (`vestmd/engine.py`) |
| P4 | Step-up approval token + PDP re-evaluation | **DONE** | `vestmd/engine.py` step-up branch, `tests/test_adversarial_cves.py` 07/09 |
| P5 | Unknown `approved`-style context members rejected explicitly | **LOCKED** | rule in `docs/AUTHZEN_ADAPTER.md` §3.1; runtime ignores unknown context members instead of refusing |
| P6 | Multi-hop: `child.exp <= parent.exp` | **DONE** | `vestmd/engine.py` (`eff_ttl = min(...)`) |
| P7 | Multi-hop: scope monotonic attenuation | **DONE** | `vestmd/engine.py` (`MONOTONIC_ATTENUATION_VIOLATION`), test 06 |
| P8 | Multi-hop: parent token digest binding (`parent_token_hash`) | **LOCKED** | rule in `docs/TRUST_CHAIN.md` §1; runtime records `parent_jti` only |
| P9 | CAEP `session-revoked` cascade | **LOCKED** | cascade revocation is `DONE` (`root_epoch`/`chain_ids`, closure receipt); event emission pending |
| P10 | RFC 8785 JCS canonicalisation before hashing/comparison | **DONE** | `vestmd/jcs.py` |
| P11 | `NaN`/`Infinity` rejected at parse time, answered as a denial | **LOCKED** | today such input fails at digest time as `400` |
| P12 | Invariant-Culture numeric parsing, `TYPE_MISMATCH` denial | **LOCKED** | rule in `docs/TRUST_CHAIN.md` §4; not yet implemented in `guards.py` |
| P13 | Fail-Closed default | **DONE** | `fail_mode: fail_closed` enforced in `vestmd/parser.py`; guards deny on unevaluable input |
| P14 | `GET /.well-known/authzen-configuration` discovery document | **LOCKED** | contract in `docs/AUTHZEN_ADAPTER.md` §4; `vestmd/server.py` has no such route yet |

**Counts.** Documentation/schema/governance: 17 of 17 done. Protocol/engine: 7 done, 7 locked for the
runtime owner, 0 unassigned gaps.

## 3. What "LOCKED" means for the next owner

A locked item has a normative document, a machine-checkable schema where applicable, and a test
vector or example in this repository. The implementation must either satisfy it or change it through
`DISPUTES.md` §4 — silently diverging is a defect, because the contract digest in
`schemas/contracts/contracts.lock.json` is what a downstream consumer verifies.

## 4. Verification performed for this tag

```bash
python3 -m vestmd.cli validate                          # 7 seed policies, 16/16 rolemd base roles
python3 -m unittest discover -s tests -v                # 3 gates, incl. adversarial vectors
# contracts workflow: draft + $id + byte digest vs lock + negative controls
sha256sum schemas/contracts/*.schema.json               # equals the digests in contracts.lock.json
gh run list -R Sysruna/vestmd                             # CI green on the release commit
```

No runtime module (`vestmd/*.py`, `vestmd/lua/*`) was modified for `v0.2.2`. The package version
stays `0.1.0a1`: `v0.2.2` is a contract-version close-out, not a runtime feature release. Nothing
under `tests/` changed either: the contract files, the documentation, the REUSE statements and
`tools/verify_contracts.py` are the whole diff.
