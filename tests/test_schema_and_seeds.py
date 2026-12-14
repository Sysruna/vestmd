# SPDX-License-Identifier: Apache-2.0
import unittest
from pathlib import Path

from vestmd.parser import load_policies_dir

ROOT = Path(__file__).resolve().parent.parent


class TestSchemaAndSeeds(unittest.TestCase):
    def test_seven_seed_policies_load_and_have_spdx_headers(self):
        policies_dir = ROOT / "policies"
        policies = load_policies_dir(policies_dir)
        self.assertEqual(len(policies), 7)

        for path in sorted(policies_dir.glob("*.vest.md")):
            text = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: Apache-2.0 OR CC-BY-4.0", text, f"Missing SPDX in {path.name}")

        for pid, pol in policies.items():
            fm = pol.raw_frontmatter
            self.assertEqual(fm["fail_mode"], "fail_closed")
            self.assertEqual(fm["holder_binding"], "dpop_required")
            self.assertEqual(fm["compliance_profile"]["retention_months"], 36)
            self.assertTrue(fm["compliance_profile"]["pii_pseudonymization"])
            self.assertIn("shell.exec", fm["forbid_tools"], f"shell.exec must be forbidden in {pid}")


if __name__ == "__main__":
    unittest.main()
