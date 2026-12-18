# SPDX-License-Identifier: Apache-2.0
"""Zero-framework HTTP API v1 + OpenID AuthZEN 1.0 (/access/v1/evaluation) + MCP 2026-07-28 headers."""
from __future__ import annotations

import hmac
import json
import os
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from vestmd.engine import VestEngine


def make_handler(engine: VestEngine):
    class VestHandler(BaseHTTPRequestHandler):
        def _send(self, status: int, body: dict[str, Any]) -> None:
            raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _send_problem(self, status: int, code: str, detail: str, retryable: bool = False) -> None:
            raw = json.dumps({
                "type": f"urn:x-sysruna:problem:{code}",
                "title": code.replace("_", " ").title(),
                "status": status,
                "detail": detail,
                "code": code,
                "retryable": retryable,
                "trace_id": str(uuid.uuid4()),
            }, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/problem+json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _require_admin_if_configured(self) -> bool:
            expected = os.environ.get("VESTMD_ADMIN_TOKEN", "").strip()
            if not expected:
                return True
            auth = self.headers.get("Authorization", "")
            tok = auth[7:].strip() if auth.lower().startswith("bearer ") else self.headers.get("X-Vest-Admin-Token", "").strip()
            if not tok or not hmac.compare_digest(tok, expected):
                self._send_problem(401, "unauthorized_admin", "Valid admin credential required.")
                return False
            return True

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0"))
            if length > 262144:
                raise ValueError("payload_too_large")
            if length <= 0:
                return {}
            return json.loads(self.rfile.read(length).decode("utf-8"))

        def log_message(self, format: str, *args: Any) -> None:
            return  # quiet during tests

        def do_GET(self) -> None:
            if self.path in ("/health", "/healthz", "/readyz"):
                self._send(200, {"ok": True, "status": "ready", "service": "vestmd", "policies_loaded": len(engine.policies)})
            elif self.path == "/.well-known/sysruna-service.json":
                self._send(200, {"service_urn": "urn:x-sysruna:service:vestmd@0.2.2", "version": "0.2.2", "contracts_version": "0.3.0"})
            elif self.path == "/.well-known/authzen-configuration":
                host = self.headers.get("Host", "localhost")
                proto = self.headers.get("X-Forwarded-Proto", "http")
                base_u = f"{proto}://{host}"
                self._send(200, {
                    "policy_decision_point": base_u,
                    "access_evaluation_endpoint": f"{base_u}/access/v1/evaluation",
                    "access_evaluations_endpoint": f"{base_u}/access/v1/evaluations",
                })
            elif self.path == "/v1/policies":
                self._send(200, {"ok": True, "policies": engine.list_policies()})
            elif self.path == "/.well-known/jwks.json":
                self._send(200, engine.codec.jwks())
            else:
                self._send(404, {"ok": False, "error": "not_found"})

        def do_POST(self) -> None:
            try:
                body = self._read_json()
            except ValueError as exc:
                if str(exc) == "payload_too_large":
                    self._send_problem(413, "payload_too_large", "Request body exceeds 256 KB limit.")
                else:
                    self._send_problem(400, "invalid_json", "Malformed JSON request body.")
                return
            except Exception:
                self._send_problem(400, "invalid_json", "Malformed JSON request body.")
                return

            try:
                if self.path == "/v1/vest/issue":
                    if not self._require_admin_if_configured(): return
                    res = engine.issue(
                        policy_id=body["policy_id"],
                        role_id=body["role_id"],
                        agent_id=body["agent_id"],
                        delegated_user_id=body["delegated_user_id"],
                        dpop_jkt=body["dpop_jkt"],
                        requested_tools=body.get("requested_tools"),
                        ttl_sec=body.get("ttl_sec"),
                        max_calls=body.get("max_calls"),
                        correlation_id=body.get("correlation_id"),
                    )
                    self._send(200, {"ok": True, **res})
                    return

                if self.path == "/v1/vest/delegate":
                    res = engine.delegate(
                        parent_token=body["parent_token"],
                        child_agent_id=body["child_agent_id"],
                        child_dpop_jkt=body["child_dpop_jkt"],
                        requested_tools=body.get("requested_tools"),
                        ttl_sec=body.get("ttl_sec"),
                        correlation_id=body.get("correlation_id"),
                    )
                    self._send(200, {"ok": True, **res})
                    return

                if self.path == "/v1/vest/revoke":
                    if not self._require_admin_if_configured(): return
                    res = engine.revoke(
                        root_epoch=body["root_epoch"],
                        jti=body.get("jti"),
                        reason=body.get("reason", "operator_killswitch"),
                        upstream_barrier_results=body.get("upstream_barrier_results"),
                        correlation_id=body.get("correlation_id"),
                    )
                    self._send(200, {"ok": True, **res})
                    return

                if self.path == "/v1/vest/check":
                    auth = self.headers.get("Authorization", "")
                    parts = auth.split(" ", 1)
                    scheme = parts[0] if len(parts) == 2 else ""
                    token = parts[1] if len(parts) == 2 else body.get("vest_token", "")
                    dpop = self.headers.get("DPoP") or body.get("dpop_proof")
                    # Support MCP 2026-07-28 headers (Mcp-Method / Mcp-Name) for pre-body routing
                    mcp_name = self.headers.get("Mcp-Name")
                    tool_name = body.get("tool_name") or mcp_name or ""
                    action = body.get("action") or self.headers.get("Mcp-Method") or "invoke"
                    proto = self.headers.get("X-Forwarded-Proto", "http")
                    htu = body.get("htu") or f"{proto}://{self.headers.get('Host', 'localhost')}{self.path}"

                    res = engine.check(
                        vest_token=token,
                        auth_scheme=scheme or body.get("auth_scheme", ""),
                        dpop_proof=dpop,
                        htm=body.get("htm", "POST"),
                        htu=htu,
                        tool_name=tool_name,
                        action=action,
                        canonical_resource_uri=body.get("canonical_resource_uri", "urn:resource:default"),
                        params=body.get("params") or {},
                        hitl_receipt=body.get("hitl_receipt"),
                        hitl_receipts=body.get("hitl_receipts"),
                        live_context_state_hash=body.get("live_context_state_hash"),
                        correlation_id=body.get("correlation_id"),
                    )
                    code = 200 if res["decision"] in ("ALLOW", "REQUIRE_HITL") else res.get("http_status", 403)
                    self._send(code, {"ok": res["decision"] == "ALLOW", **res})
                    return

                if self.path == "/access/v1/evaluation":
                    # OpenID AuthZEN 1.0 compatible adapter
                    ctx = body.get("context") or {}
                    auth = self.headers.get("Authorization", "")
                    parts = auth.split(" ", 1)
                    scheme = parts[0] if len(parts) == 2 else ctx.get("auth_scheme", "")
                    token = parts[1] if len(parts) == 2 else ctx.get("vest_token", "")
                    dpop = self.headers.get("DPoP") or ctx.get("dpop_proof")
                    tool_name = (body.get("resource") or {}).get("id") or ""
                    action = (body.get("action") or {}).get("name") or "invoke"
                    htu = ctx.get("htu") or f"http://{self.headers.get('Host', 'localhost')}{self.path}"
                    res = engine.check(
                        vest_token=token,
                        auth_scheme=scheme,
                        dpop_proof=dpop,
                        htm=ctx.get("htm", "POST"),
                        htu=htu,
                        tool_name=tool_name,
                        action=action,
                        canonical_resource_uri=(body.get("resource") or {}).get("type", "urn:resource:default"),
                        params=ctx.get("params") or {},
                        hitl_receipt=ctx.get("hitl_receipt"),
                        hitl_receipts=ctx.get("hitl_receipts"),
                        live_context_state_hash=ctx.get("live_context_state_hash"),
                    )
                    self._send(200, {
                        "decision": res["decision"] == "ALLOW",
                        "context": {
                            "vest_decision": res["decision"],
                            "code": res["code"],
                            "reason": res.get("reason", "OK"),
                        },
                    })
                    return

                self._send(404, {"ok": False, "error": "not_found"})
            except PermissionError as exc:
                self._send(403, {"ok": False, "error": "forbidden", "message": str(exc)})
            except (KeyError, ValueError) as exc:
                self._send(400, {"ok": False, "error": "bad_request", "message": str(exc)})

    return VestHandler


def create_server(engine: VestEngine, host: str = "127.0.0.1", port: int = 8081) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), make_handler(engine))
