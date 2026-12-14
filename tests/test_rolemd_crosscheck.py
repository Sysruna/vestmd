# SPDX-License-Identifier: Apache-2.0
import json
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from vestmd.engine import VestEngine
from vestmd.token import ed25519_public_jwk, jwk_thumbprint_rfc7638

ROOT = Path(__file__).resolve().parent.parent


class TestRolemdCrossCheck(unittest.TestCase):
    def setUp(self):
        self.engine = VestEngine.from_dir(ROOT / "policies")
        self.roles = json.loads((ROOT / "tests" / "rolemd_snapshot_15.json").read_text(encoding="utf-8"))
        self.jkt = jwk_thumbprint_rfc7638(ed25519_public_jwk(Ed25519PrivateKey.generate().public_key()))

    def test_all_15_rolemd_urns_are_covered_by_seed_policies(self):
        covered = set()
        for pol in self.engine.policies.values():
            covered.update(pol.raw_frontmatter["linked_role_ids"])
        expected = {r["role_id"] for r in self.roles}
        self.assertEqual(covered, expected, f"Uncovered rolemd URNs: {expected - covered}")

    def test_forbid_cannot_be_escalated_and_unlinked_role_is_denied(self):
        for pid, pol in self.engine.policies.items():
            linked_role = pol.raw_frontmatter["linked_role_ids"][0]
            # Requesting a forbidden tool must fail
            for forb in pol.forbidden_tools():
                with self.assertRaises(PermissionError):
                    self.engine.issue(pid, linked_role, "agent-1", "user-1", self.jkt, requested_tools=[forb])
            # Issuing with an unlinked role must fail
            with self.assertRaises(PermissionError):
                self.engine.issue(pid, "urn:rolemd:global:9999:unknown-role", "agent-1", "user-1", self.jkt)

    def test_critical_roles_have_zero_delegation_in_finance_and_highrisk(self):
        for pid in ("vest-finance-billing-readonly", "vest-highrisk-legal-med-hitl"):
            pol = self.engine.policies[pid]
            self.assertEqual(pol.raw_frontmatter["max_delegation_depth"], 0)
            self.assertEqual(pol.raw_frontmatter["max_fanout_per_session"], 0)


if __name__ == "__main__":
    unittest.main()
