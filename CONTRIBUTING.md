# Contributing to vestmd

Thank you for contributing to `vestmd` (`VEST.md`).

## Naming discipline

Always refer to the project, CLI, packages and protocol as **`vestmd`** or **`VEST.md`** — never
standalone `vest`. Standalone `vest` collides with existing packages on npm, PyPI and crates.io and
with a registered mark, so a document, package or command that uses it is a blocking defect, not a
style preference (`DISPUTES.md` §7).

All seed policy templates keep the header `SPDX-License-Identifier: Apache-2.0 OR CC-BY-4.0`; engine,
schema, contract and test files use `SPDX-License-Identifier: Apache-2.0`. A new file without an SPDX
line fails review.

## Developer Certificate of Origin (DCO 1.1)

Every commit must be signed off under the [Developer Certificate of Origin 1.1](https://developercertificate.org):

```bash
git commit -s -m "feat: add new parameter guard"
```

which appends a trailer matching the commit author:

```
Signed-off-by: wgd85 <wgd85@users.noreply.github.com>
```

Rules:

- The sign-off email **must equal the commit author email**. A sign-off by someone else, or for a
  commit the signer did not write, is rejected.
- `.github/workflows/dco.yml` checks **every** commit of a pull request or push, not just the last
  one. A branch with one unsigned commit fails, and the fix is `git rebase --signoff` — not a
  force-push that hides the history.
- By signing off you certify the DCO: you wrote the contribution, or you have the right to submit it
  under this project's licence. There is no separate CLA.

## What belongs here, and what does not

| Accepted | Not accepted |
|---|---|
| Docs, schemas, contracts, governance, seed policy templates, adversarial test vectors | Any upstream credential, private key, token or customer record — never, in any file |
| Parameter guards, token and revocation logic that keeps the engine **keyless** | A credential store, a proxy that holds upstream secrets, or a SaaS dependency |
| A dependency the engine genuinely needs, declared in `pyproject.toml` | A forced dependency for the shared contracts: `schemas/contracts/` must stay consumable with **zero** runtime dependency |
| A change to a shared contract prepared for all six repositories that publish it | A contract change that lands in one repository only |

## Changing a shared contract

`schemas/contracts/` is shared byte-for-byte with the five other repositories that publish the
standard. Read [`docs/CONTRACTS.md`](docs/CONTRACTS.md) §6 first.

1. Classify the change: additive (**MINOR**) or breaking (**MAJOR**).
2. Change the bytes and `schemas/contracts/contracts.lock.json` together. The lock records the SHA-256
   of each file, and CI fails when the two disagree, when a file is missing, or when a negative
   control is accepted.
3. Land the identical bytes in every other repository that publishes the standard in the same release
   window. There is no per-repository `$id` to adjust any more; the files are the same files.
4. A published tag is never rewritten: a change means a new contract version, a new `$id` path and new
   URN suffixes.

## Fail-closed rule

When a contribution has to choose between allowing something it cannot verify and denying it, it
denies. A guard that cannot parse its input denies; a store that cannot answer denies; a numeric
comparison that cannot be exact denies. Any exception to this needs an entry in `docs/decisions/`.

## Local verification

```bash
# 3 gates: schema/seeds/rolemd cross-check, adversarial CVE vectors, HTTP API + AuthZEN
python3 -m unittest discover -s tests -v
python3 -m vestmd.cli validate

# shared contracts (same checks as .github/workflows/contracts.yml)
pip install jsonschema   # CI-only tool, not a runtime dependency of vestmd

# DCO before you push
git log --format='%h %s' --no-merges origin/main..HEAD
git rebase --signoff origin/main   # if a commit is missing its trailer
```

## Pull requests

- One concern per pull request. A contract change and a guard change are two pull requests.
- Say which `docs/P0_CONFORMANCE.md` row moves, and to which status.
- Runtime changes never ride along with a documentation or governance release: `v0.2.0` is a
  contract lock and contains no runtime change.

## Contribution licensing

By submitting a pull request you agree that your contribution is licensed under the Apache-2.0
License (`LICENSES/Apache-2.0.txt`), and that policy-template contributions may additionally be
distributed under CC-BY-4.0 as described in `LICENSE-POLICIES`.
