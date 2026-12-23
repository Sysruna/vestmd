# Changelog


## [0.3.0] - 2026-12-24

- RFC-001 (v2) cross-room share guard (`vestmd/share_guard.py`, `POST /v1/vest/evaluate-share`, `POST /v1/vest/verify-share-approval`, RFC 8785 JCS binding, atomic single-use receipts) and `vest-messenger-friend-minimal.vest.md` preset.
- Synced `schemas/contracts/contracts.lock.json` with RFC-001 (v2) `v0.3.0` wire schemas (base `0.2.2` contracts unchanged).

## [0.2.2-hardening] - 2026-12-22
- Added `GET /ready` (`/readyz`) readiness probe and FastMCP-style MCP tool `annotations`.
- Refreshed `Sysruna` 18-module ecosystem cross-references (`toolskim`, `memseal`, `sigpass`, `clearsip`).


All notable changes are recorded here. Versions follow the release tags; a contract change is called
out separately because consumers pin a digest, not a branch.

## v0.2.2 — 2026-12-15 — contract version close-out (14 URN kinds, byte identity, REUSE)

Documentation, schema and REUSE only. **No runtime module and no test changed**; the package version
stays `0.1.0a1`.

Changed
- The five shared contracts and `schemas/contracts/contracts.lock.json` are replaced with the
  `0.2.2` release, byte-identical to `sysruna-shared-contracts-v0.2.2.zip` and to the other five
  repositories: identifier `1329` B `sha256:e9075b28…`, schema-pin `1221` B `sha256:92320fc9…`,
  authzen-decision `1319` B `sha256:79dc5061…`, problem `1855` B `sha256:9100d00d…`, receipt `3322` B
  `sha256:f93a9137…`, lock `0.2.2`.
- `identifier.schema.json` / `schema-pin.schema.json` gain the `agent`, `owner` and `adapter` URN kinds
  (14 kinds in total) and allow a dot inside `<namespace>`, so a reverse-domain label such as
  `com.stripe/rest` is a valid tool namespace. The kind list stays closed: an unregistered kind is
  still rejected.
- `receipt.schema.json` pins `receipt_version` to `"0.2.2"`; every contract `$id` moves to
  `https://schemas.sysruna.com/contracts/0.2.2/` and the lock's `lock_version` / `contract_version`
  move with it.
- `docs/AUTHZEN_ADAPTER.md`: the `resource.type` example is a complete identifier again
  (`urn:x-sysruna:tool:repo/pull-request@0.1.0`) and the section states that a URN carries its
  `@MAJOR.MINOR.PATCH` suffix, which kinds exist, and that `rolemd`'s `urn:rolemd:global:<code>:<slug>`
  seed-policy role identifiers are a separate namespace from the shared grammar.
- `.reuse/dep5` states the copyright as `2026 Sysruna` throughout (was `2026 vestmd contributors
  (Sysruna)`), and the verbatim `LICENSES/CC-BY-4.0.txt` is attributed to `2013 Creative Commons`, the
  year the licence text was published.
- `docs/CONTRACTS.md`, `docs/P0_CONFORMANCE.md`, `README.md`, `schemas/README.md` state contract version
  `0.2.2`, the real byte counts and digest prefixes, and that the lock's `wire_schemas` now name
  `schemas/pulse.schema.json` **and** `schemas/claim.schema.json` (shared by `syncdok` and `fromfive`;
  `vestmd` ships neither and says so).
- `tools/verify_contracts.py`: receipt controls use `0.2.2`, the previous contract version (`0.2.1`) is
  the negative control, and the positives now cover the `agent`, `owner` and `adapter` kinds and a
  reverse-domain namespace — 9 positive / 13 negative controls, up from 7 / 13.

Verification at this tag
- `python3 -m vestmd.cli validate` — 7 seed policies, 16/16 `rolemd` base roles
- `python3 -m unittest discover -s tests` — 14/14
- `python3 tools/verify_contracts.py` — 5 contracts byte-identical to the lock at `0.2.2`, 9 positive
  and 13 negative controls behaved

## v0.2.1 — 2026-12-15 — contract hotfix (byte identity, discovery, 16th role)

Documentation, schema and governance only. **No runtime module changed**; the package version stays
`0.1.0a1`. No test assertion changed either.

Changed
- Shared contracts moved from `contracts/` to the single standard path `schemas/contracts/`, and from
  four files to five: `identifier`, `schema-pin`, `authzen-decision`, `problem` and `receipt`. The
  files are byte-identical to the published standard ZIP (`sysruna-shared-contracts-v0.2.1.zip`) and
  to the other five repositories that ship them.
- One `schemas/contracts/contracts.lock.json` (`lock_version` `0.2.1`) replaces the per-repository
  lock: each entry carries the SHA-256 **of the file bytes**, the byte count and the `$id`, so a
  consumer verifies with `sha256sum` and the six copies stay comparable.
- Every contract `$id` is now the same URI for all products,
  `https://schemas.sysruna.com/contracts/0.2.1/<name>`, instead of a per-repository raw URL. That is
  the split this hotfix closes.
- The dual standard error contract is split in two: `authzen-decision.schema.json` (a denial is
  `200` + `{"decision": false}`, `additionalProperties: false`) and `problem.schema.json` (RFC 9457,
  `additionalProperties: true` so §3.2 extension members are allowed, `status` bounded to 400–599).
- `receipt.schema.json` gains `receipt_type: revocation`, `outcome: closed` / `partial` / `unknown`,
  `prev_receipt_digest` and `span_id`; `identifier.schema.json` gains the `role`, `overlay`, `api`,
  `catalog` and `task` URN kinds and allows pre-release/build suffixes and general `https://` pinned
  URLs.
- Seed policy mapping: the 16th base role of `rolemd` `v0.2.0`, `read-only-infra-auditor`
  (`urn:rolemd:global:2529:read-only-infra-auditor`), is bound to
  `vest-infra-k8s-readonly-triage`. Coverage is 16 of 16 base roles. The fixture
  `tests/rolemd_snapshot_15.json` gains that one role and keeps its historical v0.2.0 filename, and
  the cross-check test keeps its name and its assertions unchanged.
- `.github/workflows/contracts.yml` now runs `tools/verify_contracts.py`, which verifies byte identity
  against the lock (bytes + SHA-256), the shared `$id` prefix, Draft 2020-12 validity, every file on
  disk being in the lock, the wire schema when this repository ships one, and 13 negative / 7
  positive controls. The examples folder it used to read is gone; the controls are in the script, so
  the same check runs locally and in CI.

Added
- `docs/CONTRACTS.md` — the normative contract document (rules, the five contracts, URN grammar,
  identity digest, decision-vs-error table, receipt envelope, six-repository change policy,
  verification), replacing `contracts/README.md`.
- `docs/AUTHZEN_ADAPTER.md` §4 — the AuthZEN 1.0 PDP discovery contract
  (`GET /.well-known/authzen-configuration`): PDP-identifier derivation, unauthenticated request,
  required `policy_decision_point` / `access_evaluation_endpoint`, the optional members `vestmd`
  deliberately omits, five reader rules (D1–D5) and the runtime status (**LOCKED**).
- `.reuse/dep5` — SPDX/REUSE coverage for files that cannot carry a header (JSON schemas, GitHub
  metadata, verbatim licence texts, the seed policy templates under their dual licence).
- `tools/verify_contracts.py` — the contract check as a runnable script (`python3
  tools/verify_contracts.py`), so a reviewer reproduces the CI verdict without reading workflow YAML.

Fixed
- Stale contract paths and counts across `README.md`, `schemas/README.md`, `CONTRIBUTING.md`,
  `DISPUTES.md`, `LICENSES/README.md`, `.github/PULL_REQUEST_TEMPLATE.md`, `docs/RELEASING.md`,
  `docs/P0_CONFORMANCE.md` and `docs/TRUST_CHAIN.md`; `docs/P0_CONFORMANCE.md` is now the `v0.2.1`
  record (17 of 17 documentation items, 7 of 14 protocol items done, 7 locked).

## v0.2.0 — 2026-12-15 — P0 contract & governance lock

Documentation, schema and governance only. **No runtime module changed**; the package version stays
`0.1.0a1`.

Added
- Shared lightweight contracts (`contracts/`): identifier (URN + SHA-256), schema version & tag pin,
  dual standard error (AuthZEN `200` + `{"decision": false}` vs RFC 9457 + RFC 6750), and the common
  receipt envelope for execution/decision/settlement. Zero runtime dependencies.
- `contracts/contracts.lock.json` with the identity digest of each contract; identical (except
  `$id`) to the lock in `Sysruna/fromfive`.
- `contracts/examples/` — one valid example per shape plus negative controls, validated in CI.
- `docs/AUTHZEN_ADAPTER.md` — decision-vs-error rules and the step-up approval contract that forbids
  a PEP from asserting `approved: true` (AuthZEN bounded grants, issue #521).
- `docs/TRUST_CHAIN.md` — WIMSE multi-hop attenuation (`child.exp <= parent.exp`, scope monotonicity,
  parent-token binding), CAEP `session-revoked` cascade, RFC 8785 canonicalisation,
  Invariant-Culture numeric parsing, fail-closed defaults.
- `docs/P0_CONFORMANCE.md` — every P0 item with status and evidence.
- `docs/RELEASING.md` — OIDC Trusted Publishing, no long-lived publish token, manual approval gate,
  immutable tags.
- `docs/decisions/` — decision-record index and template.
- `LICENSES/` (Apache-2.0, CC-BY-4.0 verbatim), `NOTICE`, `DISPUTES.md`, `SECURITY.md`,
  `schemas/README.md`, `CHANGELOG.md`.
- `.github/workflows/dco.yml` — DCO 1.1 on every commit of a push or pull request.
- `.github/workflows/contracts.yml` — Draft 2020-12 check, tag-pin check, digest-versus-lock check,
  example validation, negative controls.

Changed
- Every schema `$id` is pinned to an immutable `v0.2.0` raw URL instead of `vestmd.org`, per the
  schema-pin contract (`schemas/*.schema.json`).
- `README.md` documents the contract index, the governance set and the per-release status;
  `CONTRIBUTING.md` states the DCO 1.1 rules, the two-repository contract change policy and the
  fail-closed rule.

## v0.1.0-alpha — 2026-12-14 — initial public release

Keyless JIT delegation engine: Ed25519 `vest+jwt` + mandatory DPoP, single-RTT Redis revocation with
`root_epoch` kill switch and shared quota, monotonic sub-agent delegation, four Confused-Deputy
parameter guards, RFC 8785 HITL binding with TOCTOU drift check and single-use consumption, signed
revocation closure receipts, an OpenID AuthZEN 1.0 adapter with MCP header routing, seven seed
`VEST.md` policies mapped 1:1 to fifteen `rolemd` role URNs, and the 3-Gate verification suite.
