# SPDX-License-Identifier: Apache-2.0
"""RFC-001 (v2) Cross-Room Share Guard: I1/I2 matrix, I3 RFC 8785 JCS binding, single-use receipts."""
from __future__ import annotations

import datetime
import hashlib
import hmac
import threading
import uuid
from typing import Any

from vestmd.jcs import canonicalize_jcs


def _utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def compute_share_payload_digest(
    payload_text: str,
    artifacts: list[dict[str, Any]] | None = None,
) -> str:
    """Compute canonical RFC 8785 JCS SHA-256 over payload text and sorted artifact digests."""
    norm_artifacts = sorted(
        [
            {
                "artifact_id": str(a.get("artifact_id") or ""),
                "sha256": str(a.get("sha256") or ""),
            }
            for a in (artifacts or [])
        ],
        key=lambda x: (x["artifact_id"], x["sha256"]),
    )
    canonical = canonicalize_jcs(
        {
            "artifacts": norm_artifacts,
            "payload": str(payload_text or ""),
        }
    )
    return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def evaluate_cross_room_share(
    *,
    source_room_id: str,
    target_room_id: str,
    owner_present: bool,
    is_private_only: bool,
    trigger_kind: str = "agent_proactive",
    cross_room_policy: str = "owner_explicit_pull_allow",
    trace_id: str | None = None,
) -> dict[str, Any]:
    """Evaluate RFC-001 Section 4.3 matrix (Invariants I1 & I2)."""
    eff_trace = trace_id or f"tr_{uuid.uuid4().hex[:16]}"
    src = str(source_room_id or "").strip()
    dst = str(target_room_id or "").strip()
    if not src or not dst:
        return {
            "decision": "DENY",
            "allow": False,
            "code": "INVALID_ROOM_SCOPE",
            "step_up_required": False,
            "policy_rule": "I1_FAIL_CLOSED_MISSING_ROOM",
            "trace_id": eff_trace,
        }

    # Same room: direct allow
    if src == dst:
        return {
            "decision": "ALLOW",
            "allow": True,
            "code": "SAME_ROOM_ALLOW",
            "step_up_required": False,
            "policy_rule": "SAME_ROOM",
            "trace_id": eff_trace,
        }

    # Invariant I2: owner absent OR external member/agent present -> ALWAYS require approval
    if not owner_present or not is_private_only:
        return {
            "decision": "APPROVAL_REQUIRED",
            "allow": False,
            "code": "CROSS_ROOM_APPROVAL_REQUIRED",
            "step_up_required": True,
            "bypassable": False,
            "policy_rule": "I2_OWNER_ABSENT_OR_EXTERNAL",
            "trace_id": eff_trace,
        }

    # Private owner-only room: separate proactive vs owner-explicit pull
    if trigger_kind == "owner_explicit_pull" and cross_room_policy == "owner_explicit_pull_allow":
        return {
            "decision": "ALLOW_ONE_SHOT",
            "allow": True,
            "code": "OWNER_EXPLICIT_PULL_ALLOW",
            "step_up_required": False,
            "scope": "one_shot",
            "policy_rule": "PRIVATE_OWNER_EXPLICIT_PULL",
            "trace_id": eff_trace,
        }

    return {
        "decision": "APPROVAL_REQUIRED",
        "allow": False,
        "code": "CROSS_ROOM_APPROVAL_REQUIRED",
        "step_up_required": True,
        "bypassable": False,
        "policy_rule": "PRIVATE_AGENT_PROACTIVE_OR_STRICT",
        "trace_id": eff_trace,
    }


class ShareApprovalVerifier:
    """Atomic single-use verifier enforcing RFC-001 Invariant I3 (TOCTOU JCS binding)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._consumed: set[str] = set()
        self._prev_receipt_digest = "sha256:" + ("0" * 64)

    def verify_and_consume(
        self,
        *,
        request_id: str,
        decision: str,
        payload_text: str,
        artifacts: list[dict[str, Any]] | None,
        expected_digest: str,
        approved_artifact_ids: list[str] | None = None,
        actor_urn: str = "urn:x-sysruna:owner:sysruna/share-approver@0.3.0",
        expires_at: str | None = None,
        trace_id: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        eff_trace = trace_id or f"tr_{uuid.uuid4().hex[:16]}"
        rid = str(request_id or "").strip()
        if not rid:
            return 400, {"ok": False, "code": "MISSING_REQUEST_ID", "trace_id": eff_trace}

        if decision not in ("approved", "modified"):
            return 403, {"ok": False, "code": "APPROVAL_NOT_GRANTED", "decision": decision, "trace_id": eff_trace}

        if expires_at:
            try:
                exp = datetime.datetime.fromisoformat(str(expires_at).replace("Z", "+00:00"))
                if datetime.datetime.now(datetime.timezone.utc) >= exp:
                    return 403, {"ok": False, "code": "APPROVAL_EXPIRED", "trace_id": eff_trace}
            except ValueError:
                return 400, {"ok": False, "code": "INVALID_EXPIRES_AT", "trace_id": eff_trace}

        # Filter artifacts to approved subset if provided; reject unauthorized extras
        cand_artifacts = list(artifacts or [])
        if approved_artifact_ids is not None:
            allowed_set = set(str(x) for x in approved_artifact_ids)
            extra = [str(a.get("artifact_id") or "") for a in cand_artifacts if str(a.get("artifact_id") or "") not in allowed_set]
            if extra:
                return 403, {
                    "ok": False,
                    "code": "UNAUTHORIZED_ARTIFACT",
                    "unauthorized_artifact_ids": extra,
                    "trace_id": eff_trace,
                }

        computed = compute_share_payload_digest(payload_text, cand_artifacts)
        if not expected_digest or not hmac.compare_digest(computed, str(expected_digest)):
            return 403, {
                "ok": False,
                "code": "DIGEST_MISMATCH",
                "expected_digest": expected_digest,
                "computed_digest": computed,
                "trace_id": eff_trace,
            }

        with self._lock:
            if rid in self._consumed:
                return 409, {"ok": False, "code": "APPROVAL_ALREADY_CONSUMED", "trace_id": eff_trace}
            self._consumed.add(rid)
            receipt = {
                "receipt_version": "0.2.2",
                "receipt_id": f"rcpt_{uuid.uuid4().hex[:12]}",
                "receipt_type": "execution",
                "issued_at": _utc_now_iso(),
                "actor_urn": actor_urn,
                "target_urn": "urn:x-sysruna:adapter:sysruna/vestmd@0.3.0",
                "outcome": "succeeded",
                "payload_digest": computed,
                "prev_receipt_digest": self._prev_receipt_digest,
                "trace_id": eff_trace,
                "counters": {"artifact_count": len(cand_artifacts)},
            }
            self._prev_receipt_digest = "sha256:" + hashlib.sha256(
                canonicalize_jcs(receipt).encode("utf-8")
            ).hexdigest()

        return 200, {
            "ok": True,
            "verified": True,
            "consumed": True,
            "request_id": rid,
            "payload_digest": computed,
            "receipt": receipt,
            "vestmd_receipt_digest": self._prev_receipt_digest,
            "trace_id": eff_trace,
        }
