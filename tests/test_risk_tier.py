# SPDX-License-Identifier: Apache-2.0
import unittest

from vestmd.risk_tier import classify_action_risk


class RiskTierTest(unittest.TestCase):
    def test_l0_l1_l2_l3_side_effect_classification(self):
        self.assertEqual(classify_action_risk("web_search", {})["risk_level"], "L0")
        self.assertEqual(classify_action_risk("shell_exec", {"cmd": "ls -la"})["risk_level"], "L0")
        self.assertEqual(classify_action_risk("shell_exec", {"cmd": "git status"})["risk_level"], "L0")
        self.assertEqual(classify_action_risk("memory_save", {"fact": "ok"})["risk_level"], "L1")
        self.assertEqual(classify_action_risk("workspace_doc", {"action": "read", "path": "USER.md"})["risk_level"], "L0")
        self.assertEqual(classify_action_risk("workspace_doc", {"action": "write", "path": "topics/a.md"})["risk_level"], "L1")
        self.assertEqual(classify_action_risk("hub_feed_post", {"body": "hi"})["risk_level"], "L2")
        self.assertEqual(classify_action_risk("shell_exec", {"cmd": "echo hi > out.txt"})["risk_level"], "L2")

        r_del = classify_action_risk("shell_exec", {"cmd": "rm -rf /tmp/x"})
        self.assertEqual(r_del["risk_level"], "L3")
        self.assertTrue(r_del["requires_hitl"])
        self.assertTrue(r_del["rollback"])

        r_br = classify_action_risk("browser_run", {"goal": "결제 진행"})
        self.assertEqual(r_br["risk_level"], "L3")
        self.assertTrue(r_br["requires_hitl"])

        r_cred = classify_action_risk("browser_run", {"goal": "open page", "secret_refs": ["site_pw"]})
        self.assertEqual(r_cred["risk_level"], "L3")

        r_sched = classify_action_risk("schedule_manage", {"action": "delete", "id": "job_1"})
        self.assertEqual(r_sched["risk_level"], "L3")
        self.assertTrue(r_sched["requires_hitl"])

        r_pay = classify_action_risk("billing_charge", {"amount": 100})
        self.assertEqual(r_pay["risk_level"], "L3")


if __name__ == "__main__":
    unittest.main()
