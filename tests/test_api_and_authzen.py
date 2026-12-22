# SPDX-License-Identifier: Apache-2.0
import json
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from vestmd.engine import VestEngine
from vestmd.server import create_server
from vestmd.token import create_dpop_proof, ed25519_public_jwk, jwk_thumbprint_rfc7638

ROOT = Path(__file__).resolve().parent.parent


class TestHttpApiAndAuthZEN(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.engine = VestEngine.from_dir(ROOT / "policies")
        cls.srv = create_server(cls.engine, host="127.0.0.1", port=0)
        cls.port = cls.srv.server_address[1]
        cls.base = f"http://127.0.0.1:{cls.port}"
        cls.thread = threading.Thread(target=cls.srv.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def _req_full(self, method: str, path: str, body: dict | None = None, headers: dict | None = None):
        hdrs = dict(headers or {})
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            hdrs["Content-Type"] = "application/json"
        req = urllib.request.Request(self.base + path, data=data, headers=hdrs, method=method)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, dict(resp.headers.items()), json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers.items()), json.loads(e.read().decode("utf-8"))

    def _req(self, method: str, path: str, body: dict | None = None, headers: dict | None = None):
        st, _, payload = self._req_full(method, path, body, headers)
        return st, payload

    def test_full_http_lifecycle_mcp_headers_and_authzen_1_0(self):
        st, h = self._req("GET", "/health")
        self.assertEqual(st, 200)
        self.assertEqual(h["policies_loaded"], 7)

        # AuthZEN 1.0 §9 discovery (single + batch evaluations endpoints)
        st, az_disc = self._req("GET", "/.well-known/authzen-configuration")
        self.assertEqual(st, 200)
        self.assertEqual(az_disc["access_evaluation_endpoint"], f"{self.base}/access/v1/evaluation")
        self.assertEqual(az_disc["access_evaluations_endpoint"], f"{self.base}/access/v1/evaluations")

        # RFC 9728 OAuth Protected Resource metadata (MCP 2026-07-28)
        st, prm = self._req("GET", "/.well-known/oauth-protected-resource")
        self.assertEqual(st, 200)
        self.assertIn("EdDSA", prm["dpop_signing_alg_values_supported"])

        st, pols = self._req("GET", "/v1/policies")
        self.assertEqual(st, 200)
        self.assertEqual(len(pols["policies"]), 7)

        priv = Ed25519PrivateKey.generate()
        jkt = jwk_thumbprint_rfc7638(ed25519_public_jwk(priv.public_key()))

        # 1. Issue
        st, issued = self._req("POST", "/v1/vest/issue", {
            "policy_id": "vest-github-code-pr",
            "role_id": "urn:rolemd:global:2512:software-developer",
            "agent_id": "agent-dev-1",
            "delegated_user_id": "user@example.com",
            "dpop_jkt": jkt,
        })
        self.assertEqual(st, 200)
        tok = issued["vest_token"]

        # 2. Check via MCP 2026-07-28 headers (Mcp-Method / Mcp-Name)
        check_url = f"{self.base}/v1/vest/check"
        dpop = create_dpop_proof(priv, "POST", check_url, tok)
        st, chk = self._req(
            "POST", "/v1/vest/check",
            body={"params": {"repo": "Sysruna/vestmd", "branch": "agent/demo", "path": "src/main.py"}},
            headers={
                "Authorization": f"DPoP {tok}",
                "DPoP": dpop,
                "Mcp-Method": "tools/call",
                "Mcp-Name": "github.create_or_update_file",
            },
        )
        self.assertEqual(st, 200)
        self.assertEqual(chk["decision"], "ALLOW")

        # 3. Check via OpenID AuthZEN 1.0 (/access/v1/evaluation)
        az_url = f"{self.base}/access/v1/evaluation"
        dpop2 = create_dpop_proof(priv, "POST", az_url, tok)
        st, az = self._req(
            "POST", "/access/v1/evaluation",
            body={
                "subject": {"type": "agent", "id": "agent-dev-1"},
                "resource": {"type": "mcp_tool", "id": "github.get_file_contents"},
                "action": {"name": "invoke"},
                "context": {"params": {}},
            },
            headers={"Authorization": f"DPoP {tok}", "DPoP": dpop2},
        )
        self.assertEqual(st, 200)
        self.assertTrue(az["decision"])
        self.assertIn("trace_id", az["context"])

        # 3b. Missing credential on /access/v1/evaluation -> 401 problem+json + WWW-Authenticate
        st401, hdr401, prob401 = self._req_full(
            "POST", "/access/v1/evaluation",
            body={"subject": {"type": "agent", "id": "x"}, "resource": {"type": "mcp_tool", "id": "y"}},
        )
        self.assertEqual(st401, 401)
        self.assertFalse(prob401["retryable"])
        self.assertTrue(any(k.lower() == "www-authenticate" for k in hdr401))

        # 3c. Smuggled PEP self-approval boolean flag -> 400 forbidden_self_approval_flag
        st400, prob400 = self._req(
            "POST", "/access/v1/evaluation",
            body={
                "subject": {"type": "agent", "id": "agent-dev-1"},
                "resource": {"type": "mcp_tool", "id": "github.get_file_contents"},
                "context": {"approved": True},
            },
            headers={"Authorization": f"DPoP {tok}"},
        )
        self.assertEqual(st400, 400)
        self.assertEqual(prob400["code"], "forbidden_self_approval_flag")
        self.assertFalse(prob400["retryable"])

        # 4. Revoke with partial upstream barrier -> PARTIAL closure status
        st, rev = self._req("POST", "/v1/vest/revoke", {
            "root_epoch": issued["root_epoch"],
            "reason": "test_partial_closure",
            "upstream_barrier_results": {"proxy_github_iat_revoke": "PARTIAL"},
        })
        self.assertEqual(st, 200)
        self.assertEqual(rev["closure_status"], "PARTIAL")
        self.assertIn("signature", rev["closure_receipt"])


if __name__ == "__main__":
    unittest.main()
