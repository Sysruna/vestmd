# Disputes and Decision Record

This document says how a disagreement about `vestmd` (`VEST.md`) is raised, decided and recorded,
so that a contested change does not depend on who spoke last in a thread.

It covers technical disputes, conformance claims, security findings, licensing questions, and the
use of the project name. It does not create legal rights and is not legal advice; where a real
dispute needs a lawyer, this document only says who decides the project's own next step.

## 1. What counts as a dispute

| Kind | Example | First stop |
|---|---|---|
| **Behaviour** | "A sub-agent token outlives its parent's `exp`." | Issue with a failing test vector |
| **Conformance** | "AuthZEN 1.0 requires `200` on denial, this returns `403`." | Issue citing the clause (§4 below) |
| **Contract** | "Changing this field breaks `FromFive`." | Issue in `vestmd`, per `docs/CONTRACTS.md` §6 |
| **Security** | "The SQL guard can be bypassed." | Private advisory, never a public issue |
| **Licensing** | "This file has no SPDX line." | Issue; fixed by the licence owner of that path |
| **Naming** | "This package is published as `vest`." | Blocking issue; see §7 |

## 2. Raising it

1. Open an issue in this repository with: the exact input, the observed output, the expected
   output, and the clause or test that supports the expectation. A reproduction beats a description.
2. Label it `dispute` and name the kind from §1.
3. Security findings do **not** go through issues. Use GitHub private security advisories
   (`SECURITY.md`). A public issue containing exploit detail is closed and the reporter is asked to
   re-file privately, with no other consequence for the reporter.

## 3. Timeline

| Stage | Window | What happens |
|---|---|---|
| Response | 7 days | A maintainer acknowledges the issue and states which branch of §1 it is |
| Comment | 14 days | Anyone may argue in the thread; the reporter may revise the proposal |
| Decision | 21 days | A maintainer writes the decision, the reasoning and the alternatives rejected |
| Implementation | next release | If accepted, the change lands with a test that fails before and passes after |
| Security fix | per `SECURITY.md` | Private triage, then coordinated disclosure |

A dispute that misses the response window is escalated by tagging the repository maintainers in the same thread.
Silence is not a decision: an issue with no decision after 21 days is treated as open, not refused.

## 4. Standing of a conformance claim

A standards claim wins over an opinion only with the clause attached. For this project the
operative clauses are:

- **OpenID AuthZEN 1.0** — a denied evaluation is `HTTP 200` with `{"decision": false}`; `401`/`403`
  are transport and authentication outcomes (`docs/AUTHZEN_ADAPTER.md` §1).
- **AuthZEN bounded grants (issue #521)** — a PEP-supplied `approved: true` flag is not evidence of
  approval; approval is an owner-signed token re-evaluated by the PDP (`docs/AUTHZEN_ADAPTER.md` §3).
- **IETF WIMSE / `draft-ietf-wimse-aims`** — multi-hop delegation attenuates monotonically and a
  child never outlives its parent (`docs/TRUST_CHAIN.md` §1).
- **OpenID CAEP** — revoking a parent session revokes its descendants (`docs/TRUST_CHAIN.md` §2).
- **RFC 8785 / RFC 9457 / RFC 6750 / RFC 9449** — canonicalization, problem details, bearer
  challenges, proof-of-possession.
- **RFC 8141** — the URN grammar behind every shared contract identifier.

If two cited clauses conflict, the stricter one holds: the engine fails closed.

## 5. Who decides

- The repository maintainer (the Sysruna maintainers) decides, and must give reasons a reader can check.
- A decision that changes a shared contract needs the same decision recorded in every other
  repository that publishes it (`docs/CONTRACTS.md` §6); one repository cannot move the contract alone.
- A decision never overrides the licence of a file, the DCO requirement, or the zero-dependency
  rule. Those are not up for a vote in a thread; changing one is a MAJOR governance change (§6).

## 6. Recording the decision

Accepted design decisions that someone could reasonably dispute later land as a short record in
`docs/decisions/NNNN-<slug>.md`:

```
# NNNN — <decision in one line>
Status: accepted | rejected | superseded by NNNN
Context: <the dispute, the constraints>
Decision: <what will be true after this>
Consequences: <what breaks, what is now forbidden>
Clauses: <specification references>
```

`CHANGELOG`-style history lives in the release notes; the decision record explains *why*.

A published tag is immutable. If a decision invalidates a shipped tag, the record says so and a new
version is released; the old tag is never rewritten and its URL keeps serving the old bytes.

## 7. Project name

`vestmd` and `VEST.md` are used together, always. Standalone `vest` collides with existing
packages and a registered mark, so any publication, package, CLI command or document that uses
standalone `vest` as the product name is a blocking defect, not a style preference. See
`CONTRIBUTING.md` §Naming.

## 8. Conduct

Arguments are about artefacts: inputs, outputs, clauses, tests. A comment addressed to a person's
motives rather than a claim is removed from the thread and the substantive part is kept. Repeated
personal attacks end the participant's ability to comment on this repository.

## 9. Nothing here limits a licence

Nothing in this document adds a restriction to Apache-2.0 or CC-BY-4.0, and nothing here is a
patent licence beyond what those licences already grant.
