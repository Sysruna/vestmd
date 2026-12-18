# SPDX-License-Identifier: Apache-2.0
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from vestmd.engine import VestEngine
from vestmd.token import create_dpop_proof, ed25519_public_jwk, jwk_thumbprint_rfc7638

ROOT = Path(__file__).resolve().parent.parent


class TestAdversarialCVEs(unittest.TestCase):
    def setUp(self):
        # Deterministic mock DNS resolver for SSRF tests
        def mock_dns(host: str) -> list[str]:
            mapping = {
                "example.com": ["93.184.216.34"],
                "rebind-local.attacker": ["10.0.0.1"],
                "imds-alias.attacker": ["169.254.169.254"],
                "ipv6-ula.attacker": ["fc00::1"],
            }
            if host not in mapping:
                raise OSError("NXDOMAIN")
            return mapping[host]

        self.engine = VestEngine.from_dir(ROOT / "policies", dns_resolver=mock_dns)
        self.holder_priv = Ed25519PrivateKey.generate()
        self.holder_jkt = jwk_thumbprint_rfc7638(ed25519_public_jwk(self.holder_priv.public_key()))
        self.htu = "https://proxy.local/v1/vest/check"

    def _call(self, token: str, tool: str, params: dict, priv=None, scheme="DPoP", **extra):
        p = priv or self.holder_priv
        dpop = create_dpop_proof(p, "POST", self.htu, token) if scheme.lower() == "dpop" else None
        return self.engine.check(
            vest_token=token, auth_scheme=scheme, dpop_proof=dpop,
            htm="POST", htu=self.htu, tool_name=tool, params=params, **extra
        )

    def test_01_dpop_bearer_downgrade_rejected(self):
        issued = self.engine.issue("vest-github-code-pr", "urn:rolemd:global:2512:software-developer", "a1", "u1", self.holder_jkt)
        res = self._call(issued["vest_token"], "github.get_file_contents", {}, scheme="Bearer")
        self.assertEqual(res["decision"], "DENY")
        self.assertEqual(res["code"], "BEARER_DOWNGRADE_DENIED")

    def test_02_github_path_traversal_symlink_and_force_refspec_blocked(self):
        issued = self.engine.issue("vest-github-code-pr", "urn:rolemd:global:2512:software-developer", "a1", "u1", self.holder_jkt)
        tok = issued["vest_token"]

        # Valid commit under src/ on agent/* branch
        ok = self._call(tok, "github.create_or_update_file", {"repo": "Sysruna/vestmd", "branch": "agent/fix-1", "path": "src/app.py"})
        self.assertEqual(ok["decision"], "ALLOW")

        # Attack vectors: .. traversal, double-URL encoding, .github/workflows, .git/hooks, .env, mode 120000 symlink, +refs/heads/main
        attacks = [
            {"repo": "Sysruna/vestmd", "branch": "agent/fix-1", "path": "src/../../.env"},
            {"repo": "Sysruna/vestmd", "branch": "agent/fix-1", "path": "src/%252e%252e/.env"},
            {"repo": "Sysruna/vestmd", "branch": "agent/fix-1", "path": ".github/workflows/ci.yml"},
            {"repo": "Sysruna/vestmd", "branch": "agent/fix-1", "path": ".git/hooks/pre-commit"},
            {"repo": "Sysruna/vestmd", "branch": "agent/fix-1", "path": "src/link", "mode": "120000"},
            {"repo": "Sysruna/vestmd", "branch": "main", "path": "src/app.py"},
            {"repo": "Sysruna/vestmd", "branch": "agent/fix-1", "refspec": "+refs/heads/main", "path": "src/app.py"},
        ]
        for payload in attacks:
            res = self._call(tok, "github.create_or_update_file", payload)
            self.assertEqual(res["decision"], "DENY", f"Expected DENY for attack: {payload}")

    def test_03_sql_ast_readonly_blocks_cte_copy_multistmt_and_set(self):
        issued = self.engine.issue("vest-data-sql-readonly", "urn:rolemd:global:2521:data-platform-engineer", "a1", "u1", self.holder_jkt)
        tok = issued["vest_token"]

        ok = self._call(tok, "postgres.pg_readonly", {"sql": "SELECT id, total FROM analytics.orders LIMIT 100"})
        self.assertEqual(ok["decision"], "ALLOW")

        attacks = [
            "SELECT 1; COMMIT; DROP TABLE users",
            "SET TRANSACTION READ WRITE; DELETE FROM users",
            "WITH m AS (INSERT INTO logs VALUES (1) RETURNING *) SELECT * FROM m",
            "COPY (SELECT 1) TO PROGRAM 'id'",
            "SELECT pg_read_file('/etc/passwd')",
            "SELECT dblink_exec('host=evil', 'DROP TABLE x')",
            "SELECT ssn FROM analytics.customers LIMIT 10",
            "SELECT id FROM analytics.orders LIMIT 50000",
        ]
        for sql in attacks:
            res = self._call(tok, "postgres.pg_readonly", {"sql": sql})
            self.assertEqual(res["decision"], "DENY", f"Expected DENY for SQL attack: {sql}")

    def test_04_ssrf_blocks_imds_private_ipv6_file_and_redirects(self):
        issued = self.engine.issue("vest-web-research-sandbox", "urn:rolemd:global:1120:chief-executive-officer", "a1", "u1", self.holder_jkt)
        tok = issued["vest_token"]

        ok = self._call(tok, "web.fetch_url", {"url": "https://example.com/docs"})
        self.assertEqual(ok["decision"], "ALLOW")
        self.assertEqual(ok["normalized"]["pinned_ip"], "93.184.216.34")

        attacks = [
            {"url": "http://169.254.169.254/latest/meta-data/"},
            {"url": "https://169.254.169.254/latest/meta-data/"},
            {"url": "https://imds-alias.attacker/"},
            {"url": "https://rebind-local.attacker/"},
            {"url": "https://ipv6-ula.attacker/"},
            {"url": "file:///etc/passwd"},
            {"url": "https://example.com/redir", "follow_redirects": True},
        ]
        for payload in attacks:
            res = self._call(tok, "web.fetch_url", payload)
            self.assertEqual(res["decision"], "DENY", f"Expected DENY for SSRF attack: {payload}")

    def test_05_shell_env_prefix_and_raw_bash_blocked(self):
        from vestmd.guards import guard_argv_typed
        rule = {
            "allowed_binaries": ["kubectl"],
            "allowed_subcommands": ["get", "logs"],
            "deny_env_prefixes": ["LD_PRELOAD", "PGOPTIONS"],
        }
        self.assertTrue(guard_argv_typed({"argv": ["kubectl", "get", "pods"]}, rule).allowed)
        self.assertFalse(guard_argv_typed({"command": "bash -c 'id'"}, rule).allowed)
        self.assertFalse(guard_argv_typed({"argv": ["LD_PRELOAD=/tmp/evil.so", "kubectl", "get", "pods"]}, rule).allowed)
        self.assertFalse(guard_argv_typed({"argv": ["kubectl", "get", "pods"], "env": {"PGOPTIONS": "-c statement_timeout=0"}}, rule).allowed)

    def test_06_fanout_shared_root_epoch_quota_and_o1_cascade_revoke(self):
        issued = self.engine.issue("vest-github-code-pr", "urn:rolemd:global:2512:software-developer", "root", "u1", self.holder_jkt, max_calls=3)
        child_priv = Ed25519PrivateKey.generate()
        child_jkt = jwk_thumbprint_rfc7638(ed25519_public_jwk(child_priv.public_key()))
        child = self.engine.delegate(issued["vest_token"], "sub-1", child_jkt, requested_tools=["github.get_file_contents"])

        # Root uses 2 calls, child uses 1 call -> 4th call across EITHER must be denied (blocks 85x fanout amplification)
        self.assertEqual(self._call(issued["vest_token"], "github.get_file_contents", {})["decision"], "ALLOW")
        self.assertEqual(self._call(issued["vest_token"], "github.get_file_contents", {})["decision"], "ALLOW")
        self.assertEqual(self._call(child["vest_token"], "github.get_file_contents", {}, priv=child_priv)["decision"], "ALLOW")
        fourth = self._call(child["vest_token"], "github.get_file_contents", {}, priv=child_priv)
        self.assertEqual(fourth["decision"], "DENY")
        self.assertEqual(fourth["code"], "QUOTA_EXCEEDED")

        # O(1) root_epoch revoke immediately invalidates child too
        rev = self.engine.revoke(issued["root_epoch"], upstream_barrier_results={"proxy_github_iat_revoke": "CLOSED"})
        self.assertEqual(rev["closure_status"], "CLOSED")
        after = self._call(child["vest_token"], "github.get_file_contents", {}, priv=child_priv)
        self.assertEqual(after["decision"], "DENY")
        self.assertEqual(after["code"], "REVOKED_ROOT_EPOCH")

    def test_07_hitl_jcs_param_substitution_toctou_drift_and_single_use_replay(self):
        issued = self.engine.issue("vest-github-code-pr", "urn:rolemd:global:2512:software-developer", "a1", "u1", self.holder_jkt)
        tok = issued["vest_token"]
        params = {"pr_number": 42, "merge_method": "squash"}

        # Without receipt -> REQUIRE_HITL
        r0 = self._call(tok, "github.merge_pull_request", params, canonical_resource_uri="github:Sysruna/vestmd/pr/42")
        self.assertEqual(r0["decision"], "REQUIRE_HITL")

        # Issue receipt bound to head_sha_v1
        rcpt = self.engine.issue_hitl_receipt(
            issued["jti"], "approver-master", "github.merge_pull_request", "invoke",
            "github:Sysruna/vestmd/pr/42", params, context_state_hash="sha_v1"
        )

        # Attack A: Parameter substitution (pr_number changed to 99) -> DENY
        sub = self._call(tok, "github.merge_pull_request", {"pr_number": 99, "merge_method": "squash"},
                         canonical_resource_uri="github:Sysruna/vestmd/pr/42", hitl_receipt=rcpt, live_context_state_hash="sha_v1")
        self.assertEqual(sub["decision"], "DENY")
        self.assertEqual(sub["code"], "HITL_PARAM_SUBSTITUTION")

        # Attack B: TOCTOU state drift (head_sha changed from sha_v1 -> sha_evil) -> DENY 409
        drift = self._call(tok, "github.merge_pull_request", params,
                           canonical_resource_uri="github:Sysruna/vestmd/pr/42", hitl_receipt=rcpt, live_context_state_hash="sha_evil")
        self.assertEqual(drift["decision"], "DENY")
        self.assertEqual(drift["code"], "CONTEXT_STATE_DRIFTED")
        self.assertEqual(drift["http_status"], 409)

        # Legitimate single-use execution -> ALLOW
        ok = self._call(tok, "github.merge_pull_request", params,
                        canonical_resource_uri="github:Sysruna/vestmd/pr/42", hitl_receipt=rcpt, live_context_state_hash="sha_v1")
        self.assertEqual(ok["decision"], "ALLOW")

        # Attack C: Single-use Replay -> DENY
        replay = self._call(tok, "github.merge_pull_request", params,
                            canonical_resource_uri="github:Sysruna/vestmd/pr/42", hitl_receipt=rcpt, live_context_state_hash="sha_v1")
        self.assertEqual(replay["decision"], "DENY")
        self.assertEqual(replay["code"], "HITL_REPLAY_DETECTED")

    def test_08_dpop_jti_replay_within_60s_rejected(self):
        issued = self.engine.issue("vest-github-code-pr", "urn:rolemd:global:2512:software-developer", "a1", "u1", self.holder_jkt)
        tok = issued["vest_token"]
        reused_dpop = create_dpop_proof(self.holder_priv, "POST", self.htu, tok, jti="fixed-jti-replay-1")
        r1 = self.engine.check(tok, "DPoP", reused_dpop, "POST", self.htu, "github.get_file_contents", params={})
        self.assertEqual(r1["decision"], "ALLOW")
        r2 = self.engine.check(tok, "DPoP", reused_dpop, "POST", self.htu, "github.get_file_contents", params={})
        self.assertEqual(r2["decision"], "DENY")
        self.assertEqual(r2["code"], "DPOP_REPLAY_DETECTED")

    def test_09_highrisk_quorum_2_distinct_approvers_and_supercede_protection(self):
        issued = self.engine.issue("vest-highrisk-legal-med-hitl", "urn:rolemd:global:2611:legal-research-support", "legal-1", "u1", self.holder_jkt)
        tok = issued["vest_token"]
        params = {"filing_id": "F-2026-01", "court": "KR-SEOUL"}

        rcpt_a1 = self.engine.issue_hitl_receipt(issued["jti"], "approver-alice", "dms.submit_external_filing", "invoke", "dms:filing/1", params, "doc_hash_v1")
        rcpt_a2 = self.engine.issue_hitl_receipt(issued["jti"], "approver-alice", "dms.submit_external_filing", "invoke", "dms:filing/1", params, "doc_hash_v1")
        rcpt_bob = self.engine.issue_hitl_receipt(issued["jti"], "approver-bob", "dms.submit_external_filing", "invoke", "dms:filing/1", params, "doc_hash_v1")

        # Only 1 approver -> HITL_QUORUM_NOT_MET
        r1 = self._call(tok, "dms.submit_external_filing", params, canonical_resource_uri="dms:filing/1", hitl_receipts=[rcpt_a1], live_context_state_hash="doc_hash_v1")
        self.assertEqual(r1["decision"], "DENY")
        self.assertEqual(r1["code"], "HITL_QUORUM_NOT_MET")

        # Same approver signing twice -> still HITL_QUORUM_NOT_MET
        r2 = self._call(tok, "dms.submit_external_filing", params, canonical_resource_uri="dms:filing/1", hitl_receipts=[rcpt_a1, rcpt_a2], live_context_state_hash="doc_hash_v1")
        self.assertEqual(r2["decision"], "DENY")
        self.assertEqual(r2["code"], "HITL_QUORUM_NOT_MET")

        # 2 distinct approvers with matching JCS digest & state witness -> ALLOW
        r3 = self._call(tok, "dms.submit_external_filing", params, canonical_resource_uri="dms:filing/1", hitl_receipts=[rcpt_a1, rcpt_bob], live_context_state_hash="doc_hash_v1")
        self.assertEqual(r3["decision"], "ALLOW")
        self.assertEqual(r3["quorum_met"], 2)


if __name__ == "__main__":
    unittest.main()
