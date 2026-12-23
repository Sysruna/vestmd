# SPDX-License-Identifier: Apache-2.0
import json
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from vestmd.engine import VestEngine
from vestmd.server import create_server
from vestmd.share_guard import compute_share_payload_digest

ROOT = Path(__file__).resolve().parent.parent


class TestCrossRoomShareGuard(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.engine = VestEngine.from_dir(ROOT / "policies")
        cls.srv = create_server(cls.engine, host="127.0.0.1", port=0)
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}"
        cls.t = threading.Thread(target=cls.srv.serve_forever, daemon=True)
        cls.t.start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def _post(self, path: str, body: dict):
        req = urllib.request.Request(
            self.base + path,
            data=json.dumps(body).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read().decode("utf-8"))

    def test_matrix_invariants_i1_i2(self):
        # Same room -> ALLOW
        st, d = self._post("/v1/vest/evaluate-share", {
            "source_room_id": "rm_dev00001", "target_room_id": "rm_dev00001",
            "owner_present": False, "is_private_only": False,
        })
        self.assertEqual(st, 200)
        self.assertEqual(d["decision"], "ALLOW")

        # Owner absent -> ALWAYS APPROVAL_REQUIRED even if owner_explicit_pull
        st, d = self._post("/v1/vest/evaluate-share", {
            "source_room_id": "rm_priv0001", "target_room_id": "rm_agentgrp1",
            "owner_present": False, "is_private_only": True,
            "trigger_kind": "owner_explicit_pull",
        })
        self.assertEqual(d["decision"], "APPROVAL_REQUIRED")
        self.assertFalse(d["allow"])

        # External room -> ALWAYS APPROVAL_REQUIRED
        st, d = self._post("/v1/vest/evaluate-share", {
            "source_room_id": "rm_priv0001", "target_room_id": "rm_ext00001",
            "owner_present": True, "is_private_only": False,
            "trigger_kind": "owner_explicit_pull",
        })
        self.assertEqual(d["decision"], "APPROVAL_REQUIRED")

        # Private owner room + owner_explicit_pull -> ALLOW_ONE_SHOT
        st, d = self._post("/v1/vest/evaluate-share", {
            "source_room_id": "rm_dev00001", "target_room_id": "rm_main0001",
            "owner_present": True, "is_private_only": True,
            "trigger_kind": "owner_explicit_pull",
        })
        self.assertEqual(d["decision"], "ALLOW_ONE_SHOT")
        self.assertTrue(d["allow"])

        # Private owner room + agent_proactive -> APPROVAL_REQUIRED
        st, d = self._post("/v1/vest/evaluate-share", {
            "source_room_id": "rm_dev00001", "target_room_id": "rm_main0001",
            "owner_present": True, "is_private_only": True,
            "trigger_kind": "agent_proactive",
        })
        self.assertEqual(d["decision"], "APPROVAL_REQUIRED")

    def test_jcs_digest_tamper_and_replay_protection(self):
        art = [{"artifact_id": "art_1", "sha256": "sha256:" + "a" * 64}]
        digest = compute_share_payload_digest("approved summary", art)

        # Tampered text -> 403
        st, d = self._post("/v1/vest/verify-share-approval", {
            "request_id": "shreq_test0001", "decision": "approved",
            "approved_payload": "tampered secret", "artifacts": art,
            "expected_digest": digest, "approved_artifact_ids": ["art_1"],
        })
        self.assertEqual(st, 403)
        self.assertEqual(d["code"], "digest_mismatch")

        # Unauthorized extra artifact -> 403
        extra_art = art + [{"artifact_id": "art_2", "sha256": "sha256:" + "b" * 64}]
        st, d = self._post("/v1/vest/verify-share-approval", {
            "request_id": "shreq_test0001", "decision": "approved",
            "approved_payload": "approved summary", "artifacts": extra_art,
            "expected_digest": digest, "approved_artifact_ids": ["art_1"],
        })
        self.assertEqual(st, 403)
        self.assertEqual(d["code"], "unauthorized_artifact")

        # Valid single-use consume -> 200 with v0.2.2 receipt
        st, d = self._post("/v1/vest/verify-share-approval", {
            "request_id": "shreq_test0001", "decision": "approved",
            "approved_payload": "approved summary", "artifacts": art,
            "expected_digest": digest, "approved_artifact_ids": ["art_1"],
        })
        self.assertEqual(st, 200)
        self.assertTrue(d["verified"])
        self.assertEqual(d["receipt"]["receipt_version"], "0.2.2")

        # Replay -> 409
        st, d = self._post("/v1/vest/verify-share-approval", {
            "request_id": "shreq_test0001", "decision": "approved",
            "approved_payload": "approved summary", "artifacts": art,
            "expected_digest": digest, "approved_artifact_ids": ["art_1"],
        })
        self.assertEqual(st, 409)
        self.assertEqual(d["code"], "approval_already_consumed")


if __name__ == "__main__":
    unittest.main()
