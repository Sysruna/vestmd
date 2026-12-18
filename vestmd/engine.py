# SPDX-License-Identifier: Apache-2.0
"""Core VestEngine: issue, check, delegate, revoke (Revocation Closure), HITL JCS/TOCTOU, AIMS §11 audit."""
from __future__ import annotations

from collections import deque
import datetime
import hashlib
import time
import uuid
from pathlib import Path
from typing import Any, Callable

from vestmd.guards import run_param_guards
from vestmd.jcs import compute_params_digest
from vestmd.parser import VestPolicy, load_policies_dir
from vestmd.store import InMemoryStateStore
from vestmd.token import Ed25519JwtCodec, verify_dpop_proof


def utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")


class VestEngine:
    def __init__(
        self,
        policies: dict[str, VestPolicy],
        codec: Ed25519JwtCodec | None = None,
        store: InMemoryStateStore | None = None,
        dns_resolver: Callable[[str], list[str]] | None = None,
    ) -> None:
        self.policies = policies
        self.codec = codec or Ed25519JwtCodec()
        self.store = store or InMemoryStateStore()
        self.dns_resolver = dns_resolver
        self.audit_log: deque[dict[str, Any]] = deque(maxlen=10000)

    @classmethod
    def from_dir(cls, policies_dir: str | Path, **kwargs: Any) -> "VestEngine":
        return cls(load_policies_dir(policies_dir), **kwargs)

    def _emit_audit(
        self,
        event_type: str,
        agent_id: str,
        delegated_user_id: str,
        resource_tool: str,
        action_decision: str,
        correlation_id: str,
        posture_risk_state: str,
        revocation_reason: str | None = None,
        extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        # Pseudonymize user id per GDPR / Korean PIPA compliance_profile
        pseudo_user = "usr_" + hashlib.sha256(delegated_user_id.encode("utf-8")).hexdigest()[:16]
        event: dict[str, Any] = {
            "schema": "vestmd.audit.v1+ietf-aims-11",
            "event_type": event_type,
            "agent_id": agent_id,
            "delegated_user_id": pseudo_user,
            "resource_tool": resource_tool,
            "action_decision": action_decision,
            "timestamp_utc": utc_now_iso(),
            "correlation_id": correlation_id,
            "posture_risk_state": posture_risk_state,
            "revocation_reason": revocation_reason,
        }
        if extra:
            event["details"] = extra
        self.audit_log.append(event)
        return event

    def list_policies(self) -> list[dict[str, Any]]:
        out = []
        for p in self.policies.values():
            fm = p.raw_frontmatter
            out.append({
                "policy_id": p.policy_id,
                "policy_version": fm["policy_version"],
                "risk_tier": fm["risk_tier"],
                "license": fm["license"],
                "linked_role_ids": fm["linked_role_ids"],
                "default_ttl_sec": fm["default_ttl_sec"],
                "max_ttl_sec": fm["max_ttl_sec"],
                "max_calls": fm["max_calls"],
                "max_delegation_depth": fm["max_delegation_depth"],
                "max_fanout_per_session": fm["max_fanout_per_session"],
                "holder_binding": fm["holder_binding"],
                "policy_digest": p.policy_digest,
            })
        return out

    def issue(
        self,
        policy_id: str,
        role_id: str,
        agent_id: str,
        delegated_user_id: str,
        dpop_jkt: str,
        requested_tools: list[str] | None = None,
        ttl_sec: int | None = None,
        max_calls: int | None = None,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        if policy_id not in self.policies:
            raise ValueError(f"Unknown policy_id: {policy_id}")
        policy = self.policies[policy_id]
        fm = policy.raw_frontmatter

        if role_id not in fm["linked_role_ids"]:
            raise PermissionError(f"role_id '{role_id}' is not linked to policy '{policy_id}'")
        if not dpop_jkt:
            raise ValueError("dpop_jkt (RFC 7638 thumbprint) is required for DPoP sender-constrained token")

        allowed_all = policy.allowed_tools()
        forbidden = policy.forbidden_tools()
        if requested_tools is None:
            effective_tools = sorted(allowed_all - forbidden)
        else:
            req_set = set(requested_tools)
            if req_set & forbidden:
                raise PermissionError(f"Requested forbidden tools: {sorted(req_set & forbidden)}")
            if not req_set.issubset(allowed_all):
                raise PermissionError(f"Requested tools outside policy: {sorted(req_set - allowed_all)}")
            effective_tools = sorted(req_set)

        eff_ttl = min(ttl_sec or fm["default_ttl_sec"], fm["max_ttl_sec"])
        eff_calls = min(max_calls or fm["max_calls"], fm["max_calls"])

        now = int(time.time())
        jti = f"vst_{uuid.uuid4().hex[:16]}"
        root_epoch = f"ep_{uuid.uuid4().hex[:16]}"
        corr = correlation_id or f"cor_{uuid.uuid4().hex[:12]}"

        claims = {
            "iss": "vestmd",
            "sub": agent_id,
            "jti": jti,
            "iat": now,
            "exp": now + eff_ttl,
            "root_epoch": root_epoch,
            "chain_ids": [jti],
            "depth": 0,
            "max_depth": fm["max_delegation_depth"],
            "max_fanout": fm["max_fanout_per_session"],
            "max_calls": eff_calls,
            "policy_id": policy_id,
            "policy_digest": policy.policy_digest,
            "role_id": role_id,
            "role_digest": hashlib.sha256(role_id.encode("utf-8")).hexdigest()[:16],
            "delegated_user_id": delegated_user_id,
            "effective_tools": effective_tools,
            "cnf": {"jkt": dpop_jkt},
        }
        token = self.codec.sign(claims, typ="vest+jwt")
        audit = self._emit_audit(
            event_type="ISSUE",
            agent_id=agent_id,
            delegated_user_id=delegated_user_id,
            resource_tool=policy_id,
            action_decision="ISSUED",
            correlation_id=corr,
            posture_risk_state=fm["risk_tier"],
            extra={"jti": jti, "root_epoch": root_epoch, "effective_tools": effective_tools},
        )
        return {
            "vest_token": token,
            "token_type": "DPoP",
            "jti": jti,
            "root_epoch": root_epoch,
            "expires_in": eff_ttl,
            "effective_tools": effective_tools,
            "audit_event": audit,
        }

    def delegate(
        self,
        parent_token: str,
        child_agent_id: str,
        child_dpop_jkt: str,
        requested_tools: list[str] | None = None,
        ttl_sec: int | None = None,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        parent = self.codec.verify(parent_token, expected_typ="vest+jwt")
        policy = self.policies[parent["policy_id"]]
        fm = policy.raw_frontmatter
        corr = correlation_id or f"cor_{uuid.uuid4().hex[:12]}"

        next_depth = int(parent["depth"]) + 1
        if next_depth > int(parent["max_depth"]):
            raise PermissionError(f"Delegation depth {next_depth} exceeds max_delegation_depth ({parent['max_depth']})")

        ok_fanout, curr_fanout = self.store.increment_fanout(parent["root_epoch"], int(parent["max_fanout"]))
        if not ok_fanout:
            raise PermissionError(f"Session fan-out limit ({parent['max_fanout']}) exceeded")

        parent_tools = set(parent["effective_tools"])
        if requested_tools is None:
            child_tools = sorted(parent_tools)
        else:
            req_set = set(requested_tools)
            if not req_set.issubset(parent_tools):
                raise PermissionError(f"Monotonic attenuation violation: {sorted(req_set - parent_tools)} not in parent")
            child_tools = sorted(req_set)

        now = int(time.time())
        parent_remaining = max(1, int(parent["exp"]) - now)
        eff_ttl = min(ttl_sec or parent_remaining, parent_remaining)

        child_jti = f"vst_{uuid.uuid4().hex[:16]}"
        claims = dict(parent)
        claims.update({
            "sub": child_agent_id,
            "jti": child_jti,
            "iat": now,
            "exp": now + eff_ttl,
            "chain_ids": list(parent["chain_ids"]) + [child_jti],
            "depth": next_depth,
            "effective_tools": child_tools,
            "cnf": {"jkt": child_dpop_jkt},
        })
        child_token = self.codec.sign(claims, typ="vest+jwt")
        audit = self._emit_audit(
            event_type="DELEGATE",
            agent_id=child_agent_id,
            delegated_user_id=parent["delegated_user_id"],
            resource_tool=parent["policy_id"],
            action_decision="DELEGATED",
            correlation_id=corr,
            posture_risk_state=fm["risk_tier"],
            extra={"parent_jti": parent["jti"], "child_jti": child_jti, "depth": next_depth, "fanout": curr_fanout},
        )
        return {
            "vest_token": child_token,
            "token_type": "DPoP",
            "jti": child_jti,
            "root_epoch": parent["root_epoch"],
            "depth": next_depth,
            "effective_tools": child_tools,
            "audit_event": audit,
        }

    def issue_hitl_receipt(
        self,
        vest_jti: str,
        approver_id: str,
        tool_name: str,
        action: str,
        canonical_resource_uri: str,
        params: dict[str, Any],
        context_state_hash: str,
        ttl_sec: int = 180,
    ) -> str:
        """Helper simulating the credential proxy's signed single-use HITL approval receipt (RFC 8785 JCS + state witness)."""
        now = int(time.time())
        digest = compute_params_digest(tool_name, action, canonical_resource_uri, params)
        claims = {
            "approval_jti": f"hitl_{uuid.uuid4().hex[:16]}",
            "vest_jti": vest_jti,
            "approver_id": approver_id,
            "params_digest": digest,
            "context_state_hash": context_state_hash,
            "iat": now,
            "exp": now + ttl_sec,
        }
        return self.codec.sign(claims, typ="vest-hitl+jwt")

    def check(
        self,
        vest_token: str,
        auth_scheme: str,
        dpop_proof: str | None,
        htm: str,
        htu: str,
        tool_name: str,
        action: str = "invoke",
        canonical_resource_uri: str = "urn:resource:default",
        params: dict[str, Any] | None = None,
        hitl_receipt: str | None = None,
        hitl_receipts: list[str] | None = None,
        live_context_state_hash: str | None = None,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        params = params or {}
        corr = correlation_id or f"cor_{uuid.uuid4().hex[:12]}"

        # 1. Verify Vest JWT
        try:
            claims = self.codec.verify(vest_token, expected_typ="vest+jwt")
        except Exception as exc:
            return {"decision": "DENY", "code": "INVALID_TOKEN", "reason": str(exc)}

        policy = self.policies.get(claims["policy_id"])
        if not policy:
            return {"decision": "DENY", "code": "UNKNOWN_POLICY", "reason": "Policy not loaded (fail-closed)"}
        fm = policy.raw_frontmatter

        # 2. Enforce DPoP Sender-Constrained Binding (reject Bearer downgrade)
        expected_jkt = (claims.get("cnf") or {}).get("jkt")
        if fm["holder_binding"] == "dpop_required" or expected_jkt:
            if auth_scheme.lower() != "dpop":
                return self._deny(claims, fm, tool_name, corr, "BEARER_DOWNGRADE_DENIED", "DPoP scheme required; Bearer rejected")
            if not dpop_proof:
                return self._deny(claims, fm, tool_name, corr, "MISSING_DPOP_PROOF", "DPoP proof header missing")
            try:
                dpop_claims = verify_dpop_proof(dpop_proof, expected_jkt, htm, htu, vest_token)
            except Exception as exc:
                return self._deny(claims, fm, tool_name, corr, "INVALID_DPOP_PROOF", str(exc))
            if not self.store.consume_dpop_jti(str(dpop_claims.get("jti", "")), ttl_sec=60):
                return self._deny(claims, fm, tool_name, corr, "DPOP_REPLAY_DETECTED", "DPoP proof jti already used")

        # 3. Single-RTT atomic revocation (O(1) root_epoch + chain_ids) + shared root_epoch quota
        ttl_rem = max(1, int(claims["exp"]) - int(time.time()))
        ok_state, state_code, call_count = self.store.check_and_consume_quota(
            root_epoch=claims["root_epoch"],
            chain_ids=claims["chain_ids"],
            max_calls=int(claims["max_calls"]),
            ttl_sec=ttl_rem,
        )
        if not ok_state:
            return self._deny(claims, fm, tool_name, corr, state_code, f"State check failed: {state_code}")

        # 4. Forbid-first check
        if tool_name in policy.forbidden_tools():
            return self._deny(claims, fm, tool_name, corr, "TOOL_FORBIDDEN", f"Tool '{tool_name}' is explicitly forbidden")

        # 5. HITL step-up rule check (supports single receipt and multi-approver quorum >= 2)
        hitl_rule = policy.hitl_rule_for_tool(tool_name)
        if hitl_rule is not None:
            receipts: list[str] = list(hitl_receipts or [])
            if hitl_receipt:
                receipts.append(hitl_receipt)
            required_quorum = int(hitl_rule.get("quorum", 1))
            if not receipts:
                audit = self._emit_audit(
                    "CHECK", claims["sub"], claims["delegated_user_id"], tool_name,
                    "REQUIRE_HITL", corr, fm["risk_tier"], extra={"quorum": required_quorum}
                )
                return {
                    "decision": "REQUIRE_HITL",
                    "code": "HITL_REQUIRED",
                    "reason": f"Tool '{tool_name}' requires single-use HITL approval (quorum={required_quorum})",
                    "quorum": required_quorum,
                    "state_witness_fields": hitl_rule.get("state_witness_fields", []),
                    "params_digest": compute_params_digest(tool_name, action, canonical_resource_uri, params),
                    "audit_event": audit,
                }

            expected_digest = compute_params_digest(tool_name, action, canonical_resource_uri, params)
            verified_rcs: list[dict[str, Any]] = []
            distinct_approvers: set[str] = set()
            for r_tok in receipts:
                try:
                    rc = self.codec.verify(r_tok, expected_typ="vest-hitl+jwt")
                except Exception as exc:
                    return self._deny(claims, fm, tool_name, corr, "INVALID_HITL_RECEIPT", str(exc))
                if rc.get("vest_jti") != claims["jti"]:
                    return self._deny(claims, fm, tool_name, corr, "HITL_JTI_MISMATCH", "HITL receipt bound to a different vest_jti")
                if rc.get("params_digest") != expected_digest:
                    return self._deny(claims, fm, tool_name, corr, "HITL_PARAM_SUBSTITUTION", "RFC 8785 JCS params_digest mismatch (or SUPERCEDE invalidated prior approval)")
                if live_context_state_hash is not None and rc.get("context_state_hash") != live_context_state_hash:
                    return self._deny(
                        claims, fm, tool_name, corr, "CONTEXT_STATE_DRIFTED",
                        "Target resource state drifted between approval (t1) and execution (t2) — HTTP 409 Conflict",
                        http_status=409,
                    )
                distinct_approvers.add(str(rc.get("approver_id", "")))
                verified_rcs.append(rc)

            if len(distinct_approvers) < required_quorum:
                return self._deny(
                    claims, fm, tool_name, corr, "HITL_QUORUM_NOT_MET",
                    f"Required {required_quorum} distinct approvers, got {len(distinct_approvers)}",
                )

            ttl_hitl = int(hitl_rule.get("approval_ttl_sec", 180))
            consumed_jtis: list[str] = []
            for rc in verified_rcs:
                if not self.store.consume_hitl_once(rc["approval_jti"], ttl_sec=ttl_hitl):
                    return self._deny(claims, fm, tool_name, corr, "HITL_REPLAY_DETECTED", "Single-use HITL receipt already consumed")
                consumed_jtis.append(rc["approval_jti"])

            audit = self._emit_audit(
                "CHECK", claims["sub"], claims["delegated_user_id"], tool_name,
                "ALLOW", corr, fm["risk_tier"],
                extra={"hitl_approval_jtis": consumed_jtis, "quorum_met": len(distinct_approvers), "calls_used": call_count}
            )
            return {"decision": "ALLOW", "code": "OK_HITL_VERIFIED", "quorum_met": len(distinct_approvers), "calls_used": call_count, "audit_event": audit}

        # 6. Effective tools check
        if tool_name not in claims["effective_tools"]:
            return self._deny(claims, fm, tool_name, corr, "TOOL_NOT_GRANTED", f"Tool '{tool_name}' not in effective_tools")

        # 7. Confused Deputy parameter guards
        gres = run_param_guards(tool_name, params, fm, dns_resolver=self.dns_resolver)
        if not gres.allowed:
            if gres.code == "PUBLIC_COMMENT_REQUIRES_HITL":
                audit = self._emit_audit(
                    "CHECK", claims["sub"], claims["delegated_user_id"], tool_name,
                    "REQUIRE_HITL", corr, fm["risk_tier"], extra={"guard_code": gres.code}
                )
                return {"decision": "REQUIRE_HITL", "code": gres.code, "reason": gres.reason, "audit_event": audit}
            return self._deny(claims, fm, tool_name, corr, gres.code, gres.reason)

        audit = self._emit_audit(
            "CHECK", claims["sub"], claims["delegated_user_id"], tool_name,
            "ALLOW", corr, fm["risk_tier"], extra={"calls_used": call_count, "normalized": gres.normalized}
        )
        return {"decision": "ALLOW", "code": "OK", "calls_used": call_count, "normalized": gres.normalized, "audit_event": audit}

    def _deny(
        self,
        claims: dict[str, Any],
        fm: dict[str, Any],
        tool_name: str,
        corr: str,
        code: str,
        reason: str,
        http_status: int = 403,
    ) -> dict[str, Any]:
        audit = self._emit_audit(
            "CHECK", claims["sub"], claims["delegated_user_id"], tool_name,
            "DENY", corr, fm["risk_tier"], extra={"code": code, "reason": reason}
        )
        return {"decision": "DENY", "code": code, "reason": reason, "http_status": http_status, "audit_event": audit}

    def revoke(
        self,
        root_epoch: str,
        jti: str | None = None,
        reason: str = "operator_killswitch",
        upstream_barrier_results: dict[str, str] | None = None,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        """O(1) root_epoch cascade revocation or branch jti revocation with signed Revocation Closure Receipt."""
        corr = correlation_id or f"cor_{uuid.uuid4().hex[:12]}"
        if jti:
            self.store.revoke_jti(jti)
            scope = "branch_jti"
        else:
            self.store.revoke_epoch(root_epoch)
            scope = "root_epoch"

        barriers = {"vestmd_epoch_store": "CLOSED"}
        if upstream_barrier_results:
            barriers.update(upstream_barrier_results)

        statuses = set(barriers.values())
        if statuses == {"CLOSED"}:
            closure_status = "CLOSED"
        elif "FAILED" in statuses:
            closure_status = "FAILED"
        elif "UNKNOWN" in statuses:
            closure_status = "UNKNOWN"
        else:
            closure_status = "PARTIAL"

        receipt_payload = {
            "receipt_id": f"rcpt_{uuid.uuid4().hex[:16]}",
            "root_epoch": root_epoch,
            "target_jti": jti,
            "scope": scope,
            "closure_status": closure_status,
            "barriers": barriers,
            "issued_at_utc": utc_now_iso(),
            "exp": int(time.time()) + 86400,
        }
        signature = self.codec.sign(receipt_payload, typ="vest-closure+jwt")
        receipt_payload.pop("exp")
        receipt_payload["signature"] = signature

        audit = self._emit_audit(
            "REVOKE", "operator", "system", root_epoch, "REVOKED", corr,
            closure_status, revocation_reason=reason, extra={"scope": scope, "barriers": barriers}
        )
        return {"closure_status": closure_status, "closure_receipt": receipt_payload, "audit_event": audit}
