# P0 Conformance Status — `v0.2.0`

Scope of this tag: the P0 audit items of `P0_AUDIT_SPEC_v0.2.md` are **locked as documents,
schemas and governance**. Runtime code is owned separately (implementation/CLI owner) and is
deliberately untouched by this release, so every item below states which side of that line it is on.

Legend: **DONE** = implemented and testable in this repository · **LOCKED** = contract/document
written and pinned here, runtime not yet written against it · **GAP** = required by the spec and
missing on both sides.

## 1. Documentation, schema and governance (this release) — 100%

| # | P0 requirement | Status | Artefact |
|---|---|---|---|
| G1 | Four shared lightweight contracts (zero runtime dependencies) | **DONE** | `contracts/` — identifier, schema-pin, error, receipt schemas plus `contracts.lock.json` |
| G2 | `urn:x-sysruna:<kind>:<namespace>/<name>@<semver>` + `sha256:<hex>` | **DONE** | `contracts/identifier.schema.json`, `contracts/README.md` §3 |
| G3 | JSON Schema Draft 2020-12 + `schema_version` MAJOR.MINOR + raw URL pinning | **DONE** | `contracts/schema-pin.schema.json`; `$id` of every schema pinned to `v0.2.0` |
| G4 | Dual standard error contract (AuthZEN 200/decision vs RFC 9457 + RFC 6750) | **DONE** (contract) | `contracts/error.schema.json`, `docs/AUTHZEN_ADAPTER.md` §1 |
| G5 | Common receipt envelope (execution / decision / settlement) | **DONE** (contract) | `contracts/receipt.schema.json`, example + validation |
| G6 | `LICENSES/` with verbatim Apache-2.0 and CC-BY-4.0 texts | **DONE** | `LICENSES/`, `LICENSES/README.md` |
| G7 | `NOTICE` | **DONE** | `NOTICE` |
| G8 | `CONTRIBUTING.md` — DCO 1.1, contract change policy, zero-dependency rule | **DONE** | `CONTRIBUTING.md` |
| G9 | `DISPUTES.md` — dispute and decision record | **DONE** | `DISPUTES.md`, `docs/decisions/` |
| G10 | DCO 1.1 check on every commit of a push/PR | **DONE** | `.github/workflows/dco.yml` |
| G11 | Contracts verified in CI (draft, pin, digest, examples, negative controls) | **DONE** | `.github/workflows/contracts.yml` |
| G12 | OIDC Trusted Publishers, no long-lived publish token, manual release approval | **DONE** (policy) | `docs/RELEASING.md` |
| G13 | README raw-URL index and GitHub Topics aligned | **DONE** | `README.md` §Contract index |
| G14 | `v0.2.0` annotated tag | **DONE** | release tag `v0.2.0` |

## 2. Protocol and engine items

| # | P0 requirement | Status | Where |
|---|---|---|---|
| P1 | Denial is `HTTP 200` + `{"decision": false}` on the AuthZEN adapter | **DONE** | `vestmd/server.py`, `tests/test_api_and_authzen.py` |
| P2 | `401`/`403` only for transport/authentication, with RFC 9457 problem + RFC 6750 challenge | **LOCKED** | target shape `contracts/error.schema.json`; runtime still returns `403 {"ok": false, "error": ...}` on `/v1/vest/check` |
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

**Counts.** Documentation/schema/governance: 14 of 14 done. Protocol/engine: 7 done, 6 locked for the
runtime owner, 0 unassigned gaps.

## 3. What "LOCKED" means for the next owner

A locked item has a normative document, a machine-checkable schema where applicable, and a test
vector or example in this repository. The implementation must either satisfy it or change it through
`DISPUTES.md` §4 — silently diverging is a defect, because the contract digest in
`contracts/contracts.lock.json` is what a downstream consumer verifies.

## 4. Verification performed for this tag

```bash
python3 -m vestmd.cli validate                          # 7 seed policies
python3 -m unittest discover -s tests -v                # 3 gates, incl. adversarial vectors
# contracts workflow: draft + pin + digest + examples + negative controls
gh run list -R wgd85/vestmd                             # CI green on the release commit
```

No runtime module (`vestmd/*.py`, `vestmd/lua/*`) was modified for `v0.2.0`. The package version
stays `0.1.0a1`: `v0.2.0` is a contract and governance lock, not a runtime feature release.
