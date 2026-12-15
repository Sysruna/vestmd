# Changelog

All notable changes are recorded here. Versions follow the release tags; a contract change is called
out separately because consumers pin a digest, not a branch.

## v0.2.0 — 2026-12-15 — P0 contract & governance lock

Documentation, schema and governance only. **No runtime module changed**; the package version stays
`0.1.0a1`.

Added
- Shared lightweight contracts (`contracts/`): identifier (URN + SHA-256), schema version & tag pin,
  dual standard error (AuthZEN `200` + `{"decision": false}` vs RFC 9457 + RFC 6750), and the common
  receipt envelope for execution/decision/settlement. Zero runtime dependencies.
- `contracts/contracts.lock.json` with the identity digest of each contract; identical (except
  `$id`) to the lock in `wgd85/fromfive`.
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
