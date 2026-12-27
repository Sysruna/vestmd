## Summary

<!-- What changes, and why. Link the issue or record the dispute under DISPUTES.md. -->

## Checklist

- [ ] Runtime stays **keyless** — no credential, token, private key or customer record anywhere in the diff
- [ ] `python3 -m unittest discover -s tests -v` passes
- [ ] `python3 -m vestmd.cli validate` passes
- [ ] `schemas/contracts/` stays consumable with **zero** runtime dependency, byte-identical to `contracts.lock.json`
- [ ] Every commit carries the DCO trailer `Signed-off-by: <author> <author email>` (`git commit -s`)
- [ ] SPDX licence line on every new file (`Apache-2.0`, or `Apache-2.0 OR CC-BY-4.0` for policy templates)
- [ ] No private host, private IP, token or personal data in the diff
- [ ] If a shared contract changed: `schemas/contracts/contracts.lock.json` updated with the new digests,
      **and** the identical bytes prepared for the other five repositories (`docs/CONTRACTS.md` §6)
- [ ] If a P0 item moved: the matching row in `docs/P0_CONFORMANCE.md` is updated

## AI Disclosure & Human Verification Attestation

- [ ] AI tools were used to draft this PR (leave unchecked if fully human-written)
- [ ] **Human Verification Attestation**: I checked every factual claim in this PR against its primary source on the date recorded in the PR, and a human has verified the result.
