# SPDX-License-Identifier: Apache-2.0
import json, os, threading, unittest, urllib.error, urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from vestmd.engine import VestEngine
from vestmd.server import make_handler

ROOT = Path(__file__).resolve().parents[1]

class TestVestmdHardening(unittest.TestCase):
    def setUp(self):
        self.engine = VestEngine.from_dir(ROOT / "policies")
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(self.engine))
        self.port = self.srv.server_address[1]
        self.t = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.t.start()
        self.base = f"http://127.0.0.1:{self.port}"

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def test_authzen_discovery_and_batch_and_problem_json(self):
        with urllib.request.urlopen(self.base + "/.well-known/authzen-configuration") as r:
            d = json.loads(r.read().decode())
            self.assertIn("access_evaluation_endpoint", d)
            self.assertIn("access_evaluations_endpoint", d)
        req = urllib.request.Request(self.base + "/access/v1/evaluations", data=b"{bad", method="POST", headers={"Content-Type": "application/json"})
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(req)
        self.assertEqual(ctx.exception.code, 400)
        self.assertIn("application/problem+json", ctx.exception.headers.get("Content-Type", ""))
        prob = json.loads(ctx.exception.read().decode())
        self.assertIn("trace_id", prob)
        self.assertIn("retryable", prob)

    def test_lua_script_cluster_safe_no_crossslot_jti_keys(self):
        lua = (ROOT / "vestmd/lua/check_and_consume.lua").read_text(encoding="utf-8")
        self.assertIn("vest:revoked:jtis:{root_epoch}", lua)
        self.assertNotIn("vest:revoked:jti:{jti", lua)

if __name__ == "__main__":
    unittest.main()
