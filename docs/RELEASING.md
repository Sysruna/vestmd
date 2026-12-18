# Releasing `vestmd`

## 1. Supply chain rules (non-negotiable)

| Rule | Detail |
|---|---|
| **No long-lived publish token** | Packages are published with **PyPI Trusted Publishing (OIDC)** or not at all. A `PYPI_API_TOKEN`, `NPM_TOKEN` or equivalent secret never exists in this repository, in CI, or on a maintainer's laptop. |
| **Manual approval gate** | The publish job targets the `release` environment, which requires a maintainer approval before it runs. A tag alone cannot publish. |
| **Immutable tags** | A published tag is never moved, deleted or force-pushed. A mistake is fixed by a new version. |
| **Signed commits** | Release commits carry the DCO `Signed-off-by:` trailer (`CONTRIBUTING.md`) and are made by a maintainer, from `main`, with CI green. |
| **Build provenance** | When a wheel is published, the workflow uploads a build-provenance attestation (`pypa/gh-action-pypi-publish` with `attestations: true`), so a consumer can check that the artefact came from this repository at that commit. |
| **Protected `main`** | `main` requires a pull request and green CI for outside contributors; the contract and DCO workflows are required checks. |

CI permissions for a publish job are minimal: `permissions: {contents: read, id-token: write}` —
`id-token: write` is what mints the OIDC token that replaces the API token.

## 2. Release procedure

```bash
# 1. main is green and the tree is clean
git switch main && git pull --ff-only
gh run list -R Sysruna/vestmd -L 1

# 2. version + contracts
#    - runtime release: bump pyproject.toml version, then tag
#    - contract/governance release: pyproject version unchanged, docs/CONTRACTS.md §6 followed
python3 -m unittest discover -s tests -v

# 3. annotated tag (never lightweight: the tag carries the release note)
git tag -a vX.Y.Z -m "vestmd vX.Y.Z — <one-line summary>"
git push origin main
git push origin vX.Y.Z

# 4. GitHub release from the tag, with the conformance statement
gh release create vX.Y.Z -R Sysruna/vestmd --title "vestmd vX.Y.Z — <summary>" --notes-file <notes>.md
```

## 3. What each release note must state

1. **Which line it is**: runtime release, contract/governance lock, or both. `v0.2.0` is a
   contract and governance lock; the runtime package stays `0.1.0a1`.
2. **Conformance movement**: which `docs/P0_CONFORMANCE.md` rows changed status, and which are still
   LOCKED for the runtime owner.
3. **Contract digests**: the five `sha256:` values from `schemas/contracts/contracts.lock.json`. If
   they differ from the previous release, say which contract moved, to which contract version, and why.
4. **Breaking changes** and the migration line for each.
5. **Verification**: CI run ids that were green at the tagged commit.

## 4. Contract releases and `FromFive`

`vestmd` owns the shared contract index. A contract change lands in every repository that publishes
the standard in the same release window, with identical bytes and an identical
`contracts.lock.json` (`docs/CONTRACTS.md` §6). A release whose lock disagrees with `FromFive` — or
with the standard's own ZIP — is not published.

## 5. Rollback

A bad release is handled by a new patch release that reverts it, plus a GitHub release note pointing
at the good version. Nothing is unpublished, and no tag is rewritten: downstream consumers pin a
digest, so a moving tag would break them silently — which is the exact failure this rule exists to
prevent.

## 6. Pre-release versions

`-alpha`, `-beta`, `-rc` suffixes publish to PyPI as pre-releases and are marked "Pre-release" on
GitHub. `v0.1.0-alpha` was such a release. The runtime's first stable publish is a separate decision
recorded in `docs/decisions/`.
