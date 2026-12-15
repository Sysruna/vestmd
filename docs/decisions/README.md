# Decision records

Accepted design decisions that someone could reasonably dispute later. Format and process:
[`../../DISPUTES.md`](../../DISPUTES.md) §6.

One file per decision, `NNNN-<slug>.md`, numbered in order of acceptance. A decision is never edited
after acceptance; a change is a new record that supersedes it.

| # | Decision | Status |
|---|---|---|
| — | *(none yet — this index is created empty by the `v0.2.0` governance lock)* | — |

Template:

```markdown
# NNNN — <decision in one line>

Status: accepted | rejected | superseded by NNNN

## Context
<the dispute, the constraints, what was tried>

## Decision
<what is true after this>

## Consequences
<what breaks, what is now forbidden, what a consumer must do>

## Clauses
<specification references: RFC, OpenID, IETF draft, or an internal contract URN>
```
