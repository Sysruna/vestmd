## Summary

<!-- What changes, and why. Link the issue or record the dispute under DISPUTES.md. -->

## Checklist

- [ ] Runtime stays **keyless** — no credential, token, private key or customer record anywhere in the diff
- [ ] `python3 -m unittest discover -s tests -v` passes
- [ ] `python3 -m vestmd.cli validate` passes
- [ ] `contracts/` stays consumable with **zero** runtime dependency
- [ ] Every commit carries the DCO trailer `Signed-off-by: <author> <author email>` (`git commit -s`)
- [ ] SPDX licence line on every new file (`Apache-2.0`, or `Apache-2.0 OR CC-BY-4.0` for policy templates)
- [ ] No private host, private IP, token or personal data in the diff
- [ ] If a shared contract changed: `contracts/contracts.lock.json` regenerated, **and** the same change
      is prepared for `wgd85/fromfive` (`contracts/README.md` §6)
- [ ] If a P0 item moved: the matching row in `docs/P0_CONFORMANCE.md` is updated
