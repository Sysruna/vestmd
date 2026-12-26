# SPDX-License-Identifier: Apache-2.0
"""Zero-framework HTTP API v1 + OpenID AuthZEN 1.0 (/access/v1/evaluation) + MCP 2026-07-28 headers."""
from __future__ import annotations

import hmac
import json
import os
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from vestmd import __version__
from vestmd.engine import VestEngine
from vestmd.risk_tier import classify_action_risk
from vestmd.share_guard import ShareApprovalVerifier, compute_share_payload_digest, evaluate_cross_room_share

FORBIDDEN_APPROVAL_FLAGS = frozenset({"approved", "is_approved", "skip_hitl", "bypass_hitl"})


def make_handler(engine: VestEngine):
    share_verifier = ShareApprovalVerifier()

    class VestHandler(BaseHTTPRequestHandler):
        def _pdp_base_url(self) -> str:
            configured = os.environ.get("VESTMD_PDP_URL", "").strip().rstrip("/")
            if configured:
                return configured
            host = (self.headers.get("Host") or "localhost").strip()
            proto = (self.headers.get("X-Forwarded-Proto") or "http").split(",", 1)[0].strip()
            return f"{proto}://{host}"

        def _send(self, status: int, body: dict[str, Any]) -> None:
            raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(raw)

        def _send_problem(
            self,
            status: int,
            code: str,
            detail: str,
            retryable: bool = False,
            *,
            www_authenticate: str | None = None,
            trace_id: str | None = None,
        ) -> None:
            eff_trace = trace_id or f"tr_{uuid.uuid4().hex[:16]}"
            raw = json.dumps({
                "type": f"urn:x-sysruna:problem:{code}",
                "title": code.replace("_", " ").title(),
                "status": status,
                "detail": detail,
                "code": code,
                "retryable": bool(retryable),
                "trace_id": eff_trace,
                "ok": False,
                "error": code,
                "message": detail,
            }, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/problem+json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            if status == 401:
                self.send_header("WWW-Authenticate", www_authenticate or 'Bearer realm="vestmd", error="invalid_token"')
            elif www_authenticate:
                self.send_header("WWW-Authenticate", www_authenticate)
            self.end_headers()
            self.wfile.write(raw)

        def _require_admin_if_configured(self) -> bool:
            expected = os.environ.get("VESTMD_ADMIN_TOKEN", "").strip()
            if not expected:
                return True
            auth = self.headers.get("Authorization", "")
            tok = auth[7:].strip() if auth.lower().startswith("bearer ") else self.headers.get("X-Vest-Admin-Token", "").strip()
            if not tok or not hmac.compare_digest(tok, expected):
                self._send_problem(
                    401,
                    "unauthorized_admin",
                    "Valid admin credential required.",
                    retryable=False,
                    www_authenticate='Bearer realm="vestmd-admin", error="invalid_token"',
                )
                return False
            return True

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0"))
            if length > 262144:
                raise ValueError("payload_too_large")
            if length <= 0:
                return {}
            obj = json.loads(self.rfile.read(length).decode("utf-8"))
            if not isinstance(obj, dict):
                raise ValueError("invalid_json")
            return obj

        def log_message(self, format: str, *args: Any) -> None:
            return  # quiet during tests

        def do_GET(self) -> None:
            path = self.path.split("?", 1)[0]
            if path in ("/health", "/healthz", "/ready", "/readyz"):
                self._send(200, {
                    "ok": True,
                    "status": "ready",
                    "service": "vestmd",
                    "version": __version__,
                    "contracts_version": "0.2.2",
                    "policies_loaded": len(engine.policies),
                })
            elif path == "/.well-known/sysruna-service.json":
                self._send(200, {
                    "name": "vestmd",
                    "service_urn": f"urn:x-sysruna:adapter:sysruna/vestmd@{__version__}",
                    "version": __version__,
                    "contracts_version": "0.2.2",
                    "mcp_protocol_version": "2026-07-28",
                    "status": "public",
                    "layer": "policy",
                    "repository": "https://github.com/Sysruna/vestmd",
                    "license": "Apache-2.0",
                    "summary": "JIT least-privilege delegation, parameter guards, OpenID AuthZEN 1.0 PDP, and cascade revocation engine.",
                    "interfaces": ["http"],
                    "healthPath": "/health",
                    "authModes": ["dpop", "bearer"],
                })
            elif path == "/.well-known/authzen-configuration":
                base_u = self._pdp_base_url()
                self._send(200, {
                    "policy_decision_point": base_u,
                    "access_evaluation_endpoint": f"{base_u}/access/v1/evaluation",
                    "access_evaluations_endpoint": f"{base_u}/access/v1/evaluations",
                })
            elif path == "/.well-known/oauth-protected-resource":
                base_u = self._pdp_base_url()
                self._send(200, {
                    "resource": base_u,
                    "bearer_methods_supported": ["header"],
                    "dpop_signing_alg_values_supported": ["EdDSA"],
                    "mcp_protocol_version": "2026-07-28",
                    "resource_documentation": "https://github.com/Sysruna/vestmd",
                })
            elif path == "/v1/policies":
                self._send(200, {"ok": True, "policies": engine.list_policies()})
            elif path == "/.well-known/jwks.json":
                self._send(200, engine.codec.jwks())
            else:
                self._send_problem(404, "not_found", "Endpoint not found.", retryable=False)

        def do_POST(self) -> None:
            path = self.path.split("?", 1)[0]
            try:
                body = self._read_json()
            except ValueError as exc:
                if str(exc) == "payload_too_large":
                    self._send_problem(413, "payload_too_large", "Request body exceeds 256 KB limit.", retryable=False)
                else:
                    self._send_problem(400, "invalid_json", "Malformed JSON request body.", retryable=False)
                return
            except Exception:
                self._send_problem(400, "invalid_json", "Malformed JSON request body.", retryable=False)
                return

            try:
                if path == "/v1/vest/issue":
                    if not self._require_admin_if_configured():
                        return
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

                if path == "/v1/vest/delegate":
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

                if path == "/v1/vest/revoke":
                    if not self._require_admin_if_configured():
                        return
                    res = engine.revoke(
                        root_epoch=body["root_epoch"],
                        jti=body.get("jti"),
                        reason=body.get("reason", "operator_killswitch"),
                        upstream_barrier_results=body.get("upstream_barrier_results"),
                        correlation_id=body.get("correlation_id"),
                    )
                    self._send(200, {"ok": True, **res})
                    return

                if path == "/v1/vest/check":
                    auth = self.headers.get("Authorization", "")
                    parts = auth.split(" ", 1)
                    scheme = parts[0] if len(parts) == 2 else ""
                    token = parts[1] if len(parts) == 2 else body.get("vest_token", "")
                    dpop = self.headers.get("DPoP") or body.get("dpop_proof")
                    # Support MCP 2026-07-28 headers (Mcp-Method / Mcp-Name) for pre-body routing
                    mcp_name = self.headers.get("Mcp-Name")
                    tool_name = body.get("tool_name") or mcp_name or ""
                    if mcp_name and body.get("tool_name") and mcp_name != body.get("tool_name"):
                        self._send(403, {
                            "ok": False,
                            "decision": "DENY",
                            "code": "TOOL_FORBIDDEN",
                            "reason": "Mcp-Name header disagrees with body tool_name",
                        })
                        return
                    action = body.get("action") or self.headers.get("Mcp-Method") or "invoke"
                    proto = (self.headers.get("X-Forwarded-Proto") or "http").split(",", 1)[0].strip()
                    htu = body.get("htu") or f"{proto}://{self.headers.get('Host', 'localhost')}{path}"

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

                if path == "/access/v1/evaluation":
                    # OpenID AuthZEN 1.0 Final adapter (AUTHZEN_ADAPTER.md)
                    ctx = body.get("context") or {}
                    if not isinstance(ctx, dict):
                        self._send_problem(400, "invalid_context", "AuthZEN context must be a JSON object.", retryable=False)
                        return
                    # Reject PEP self-approval boolean flags outright (§3.1)
                    smuggled = (set(body.keys()) | set(ctx.keys())) & FORBIDDEN_APPROVAL_FLAGS
                    if smuggled:
                        self._send_problem(
                            400,
                            "forbidden_self_approval_flag",
                            f"Boolean approval flags ({', '.join(sorted(smuggled))}) are forbidden; attach a signed vest-hitl+jwt token.",
                            retryable=False,
                        )
                        return

                    auth = self.headers.get("Authorization", "")
                    parts = auth.split(" ", 1)
                    scheme = parts[0] if len(parts) == 2 else ctx.get("auth_scheme", "")
                    token = (parts[1] if len(parts) == 2 else ctx.get("vest_token", "")).strip()
                    if not token:
                        self._send_problem(
                            401,
                            "missing_vest_token",
                            "A sender-constrained vest+jwt token is required for AuthZEN evaluation.",
                            retryable=False,
                            www_authenticate='DPoP algs="EdDSA", realm="vestmd"',
                        )
                        return

                    dpop = self.headers.get("DPoP") or ctx.get("dpop_proof")
                    mcp_name = self.headers.get("Mcp-Name")
                    tool_name = (body.get("resource") or {}).get("id") or mcp_name or ""
                    if mcp_name and (body.get("resource") or {}).get("id") and mcp_name != (body.get("resource") or {}).get("id"):
                        self._send(200, {
                            "decision": False,
                            "context": {
                                "vest_decision": "DENY",
                                "code": "TOOL_FORBIDDEN",
                                "reason": "Mcp-Name header disagrees with AuthZEN resource.id",
                                "step_up_required": False,
                                "trace_id": f"tr_{uuid.uuid4().hex[:16]}",
                            },
                        })
                        return
                    action = (body.get("action") or {}).get("name") or "invoke"
                    proto = (self.headers.get("X-Forwarded-Proto") or "http").split(",", 1)[0].strip()
                    htu = ctx.get("htu") or f"{proto}://{self.headers.get('Host', 'localhost')}{path}"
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
                        hitl_receipt=ctx.get("hitl_receipt") or ctx.get("hitl_approval_token"),
                        hitl_receipts=ctx.get("hitl_receipts"),
                        live_context_state_hash=ctx.get("live_context_state_hash"),
                    )
                    # Transport/token malformed errors return 401 problem+json + WWW-Authenticate (§1 row 4)
                    if res.get("code") in ("INVALID_TOKEN", "TOKEN_EXPIRED", "DPOP_MISSING", "DPOP_INVALID"):
                        self._send_problem(
                            401,
                            str(res["code"]).lower(),
                            str(res.get("reason", "Invalid or expired vest+jwt / DPoP proof.")),
                            retryable=False,
                            www_authenticate='DPoP algs="EdDSA", realm="vestmd", error="invalid_token"',
                        )
                        return

                    trace_id = str(res.get("correlation_id") or f"tr_{uuid.uuid4().hex[:16]}")
                    decision_ctx: dict[str, Any] = {
                        "vest_decision": res["decision"],
                        "code": res["code"],
                        "reason": res.get("reason", "OK"),
                        "step_up_required": res["decision"] == "REQUIRE_HITL",
                        "trace_id": trace_id,
                    }
                    pol_id = res.get("policy_id")
                    if pol_id and pol_id in engine.policies:
                        p = engine.policies[pol_id]
                        decision_ctx["policy_urn"] = f"urn:x-sysruna:policy:vestmd/{pol_id}@0.2.2"
                        if len(p.policy_digest) == 64:
                            decision_ctx["policy_digest"] = f"sha256:{p.policy_digest}"
                    self._send(200, {
                        "decision": res["decision"] == "ALLOW",
                        "context": decision_ctx,
                    })
                    return

                if path == "/access/v1/evaluations":
                    # OpenID AuthZEN 1.0 batch Access Evaluations API
                    reqs = body.get("evaluations")
                    if not isinstance(reqs, list):
                        self._send_problem(400, "invalid_evaluations", "Field 'evaluations' must be a JSON array.", retryable=False)
                        return
                    auth = self.headers.get("Authorization", "")
                    parts = auth.split(" ", 1)
                    hdr_scheme = parts[0] if len(parts) == 2 else ""
                    hdr_token = (parts[1] if len(parts) == 2 else "").strip()
                    hdr_dpop = self.headers.get("DPoP")
                    proto = (self.headers.get("X-Forwarded-Proto") or "http").split(",", 1)[0].strip()
                    default_htu = f"{proto}://{self.headers.get('Host', 'localhost')}{path}"
                    results: list[dict[str, Any]] = []
                    for item in reqs:
                        if not isinstance(item, dict):
                            results.append({"decision": False, "context": {"vest_decision": "DENY", "code": "INVALID_ITEM", "reason": "Evaluation entry must be an object", "step_up_required": False}})
                            continue
                        ctx = item.get("context") or {}
                        token = (hdr_token or str(ctx.get("vest_token") or "")).strip()
                        if not token:
                            results.append({"decision": False, "context": {"vest_decision": "DENY", "code": "MISSING_TOKEN", "reason": "Missing vest+jwt token", "step_up_required": False}})
                            continue
                        res = engine.check(
                            vest_token=token,
                            auth_scheme=hdr_scheme or ctx.get("auth_scheme", ""),
                            dpop_proof=hdr_dpop or ctx.get("dpop_proof"),
                            htm=ctx.get("htm", "POST"),
                            htu=ctx.get("htu") or default_htu,
                            tool_name=(item.get("resource") or {}).get("id") or "",
                            action=(item.get("action") or {}).get("name") or "invoke",
                            canonical_resource_uri=(item.get("resource") or {}).get("type", "urn:resource:default"),
                            params=ctx.get("params") or {},
                            hitl_receipt=ctx.get("hitl_receipt") or ctx.get("hitl_approval_token"),
                            hitl_receipts=ctx.get("hitl_receipts"),
                            live_context_state_hash=ctx.get("live_context_state_hash"),
                        )
                        results.append({
                            "decision": res["decision"] == "ALLOW",
                            "context": {
                                "vest_decision": res["decision"],
                                "code": res["code"],
                                "reason": res.get("reason", "OK"),
                                "step_up_required": res["decision"] == "REQUIRE_HITL",
                                "trace_id": str(res.get("correlation_id") or f"tr_{uuid.uuid4().hex[:16]}"),
                            },
                        })
                    self._send(200, {"evaluations": results})
                    return

                if path == "/v1/vest/classify-risk":
                    tool_name = str(body.get("tool") or body.get("tool_name") or body.get("action") or "")
                    params = body.get("params") if isinstance(body.get("params"), dict) else body.get("args") if isinstance(body.get("args"), dict) else {}
                    if not tool_name:
                        self._send_problem(400, "missing_tool", "Field 'tool' is required.", retryable=False)
                        return
                    self._send(200, {"ok": True, "tool": tool_name, **classify_action_risk(tool_name, params)})
                    return

                if path == "/v1/vest/evaluate-share":
                    res = evaluate_cross_room_share(
                        source_room_id=str(body.get("source_room_id") or body.get("sourceRoomId") or ""),
                        target_room_id=str(body.get("target_room_id") or body.get("targetRoomId") or ""),
                        owner_present=bool(body.get("owner_present", body.get("ownerPresent", False))),
                        is_private_only=bool(body.get("is_private_only", body.get("isPrivateOnly", False))),
                        trigger_kind=str(body.get("trigger_kind") or body.get("triggerKind") or "agent_proactive"),
                        cross_room_policy=str(body.get("cross_room_policy") or body.get("crossRoomPolicy") or "owner_explicit_pull_allow"),
                        trace_id=body.get("trace_id") or body.get("traceId"),
                    )
                    res["payload_digest"] = compute_share_payload_digest(
                        str(body.get("proposed_payload") or body.get("proposedPayload") or ""),
                        body.get("proposed_artifacts") or body.get("proposedArtifacts") or [],
                    )
                    self._send(200, res)
                    return

                if path == "/v1/vest/verify-share-approval":
                    st_code, res = share_verifier.verify_and_consume(
                        request_id=str(body.get("request_id") or body.get("requestId") or ""),
                        decision=str(body.get("decision") or ""),
                        payload_text=str(body.get("approved_payload") if body.get("approved_payload") is not None else body.get("payload_text") or ""),
                        artifacts=body.get("artifacts") if body.get("artifacts") is not None else body.get("approved_artifacts") or [],
                        expected_digest=str(body.get("expected_digest") or body.get("payload_digest") or ""),
                        approved_artifact_ids=body.get("approved_artifact_ids"),
                        actor_urn=str(body.get("actor_urn") or "urn:x-sysruna:owner:sysruna/share-approver@0.3.0"),
                        expires_at=body.get("expires_at"),
                        trace_id=body.get("trace_id"),
                    )
                    if st_code == 200:
                        self._send(200, res)
                    else:
                        self._send_problem(st_code, str(res.get("code") or "share_verification_failed").lower(), str(res.get("code") or "Share approval verification failed."), retryable=False, trace_id=res.get("trace_id"))
                    return

                self._send_problem(404, "not_found", "Endpoint not found.", retryable=False)
            except PermissionError as exc:
                self._send_problem(403, "forbidden", str(exc), retryable=False)
            except (KeyError, ValueError) as exc:
                self._send_problem(400, "bad_request", str(exc), retryable=False)

    return VestHandler


def create_server(engine: VestEngine, host: str = "127.0.0.1", port: int = 8081) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), make_handler(engine))
