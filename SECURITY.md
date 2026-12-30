# Security Policy — `vestmd`

[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/Sysruna/vestmd/badge)](https://securityscorecards.dev/viewer/?uri=github.com/Sysruna/vestmd)

## Reporting a vulnerability

Open a **private security advisory** on GitHub (Security → Advisories → Report a vulnerability).
Do not open a public issue, and do not include exploit detail in a pull request description.

Include: the affected version or commit, the request or policy input that triggers it, the observed
behaviour, and what the correct behaviour should be. A failing test vector is the most useful report
this project can receive.

| Stage | Target |
|---|---|
| Acknowledgement | 3 days |
| Triage and severity | 10 days |
| Fix or mitigation in `main` | 30 days (critical), 90 days (others) |
| Coordinated public disclosure | with the reporter, after a fix is available |

## In scope

- Bypasses of the four parameter guards (`vestmd/guards.py`): canonical path & git, SQL read-only
  AST, SSRF/DNS pinning, typed argv.
- Token handling: Bearer downgrade of `vest+jwt`, DPoP `jti` replay, `cnf.jkt` substitution,
  sub-agent delegation that widens a scope or outlives its parent.
- HITL integrity: `params_digest` substitution, TOCTOU drift past `context_state_hash`,
  replay of a consumed receipt, quorum collapse.
- Revocation: a revoked `root_epoch` or `chain_ids` branch still being honoured, or a closure
  receipt reporting `CLOSED` while an upstream credential is still live.
- Numeric handling: `NaN`, `Infinity`, locale-comma and schema-mismatch inputs that reach a
  comparison instead of failing closed.

## Out of scope

- The operator-side credential proxy itself (it is not in this repository), except where `vestmd`
  fails to demand its closure barriers.
- Findings that require an already-compromised host, or that a seeded operator key is held by the
  operator.
- Denial of service by unbounded legitimate load without a concrete amplification factor.

## Security posture of this repository

`vestmd` is **keyless**: it never stores upstream SaaS or database credentials, and it is not a
credential proxy. Directly or indirectly, it is not a place to paste a token, a private key or a
customer record — such a file is removed and the credential must be rotated.

Every commit is DCO-signed (`DISPUTES.md`, `CONTRIBUTING.md`). Releases are made from `main` only,
by a maintainer, after CI is green (`docs/RELEASING.md`); no long-lived publish token exists in
this project.

## Supported versions

| Version | Supported |
|---|---|
| `v0.2.0` (contracts and governance lock) | yes |
| `v0.1.0-alpha` | security fixes only, until `v0.2.0` runtime is released |

The `v0.2.0` tag pins the shared contracts and governance documents; the runtime in this repository
is still the `0.1.0a1` package (see `docs/P0_CONFORMANCE.md`).
