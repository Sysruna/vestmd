# SPDX-License-Identifier: Apache-2.0
"""Deterministic 4-tier L0-L3 side-effect risk classification for actions & HITL metadata."""
from __future__ import annotations

import re
from typing import Any

_SAFE_SHELL_HEADS = frozenset({"ls", "pwd", "cat", "head", "tail", "grep", "egrep", "rg", "wc", "stat", "whoami", "date", "uname", "echo"})
_DESTRUCTIVE_SHELL_RE = re.compile(
    r"(?:^|[;&|]\s*)(?:sudo\s+)?(?:rm|rmdir|unlink|shred|dd|mkfs(?:\.\w+)?|fdisk|parted|kill|pkill|killall|shutdown|reboot|systemctl|service|iptables|ufw|chmod|chown)\b"
    r"|\bdocker\s+(?:rm|rmi|stop|kill|system\s+prune|volume\s+rm|compose\s+down)\b"
    r"|\bgit\s+(?:push\s+(?:--force|-f)|reset\s+--hard|clean\s+-[a-z]*f)\b"
    r"|\bcurl\b[^;&|]*(?:-X\s*(?:POST|PUT|PATCH|DELETE)|--data\b|-d\b|-F\b)"
    r"|\bwget\b[^;&|]*--post"
    r"|\b(?:apt|apt-get|yum|apk|pip3?|npm)\s+(?:install|uninstall|remove|purge)\b",
    re.IGNORECASE,
)
_SHELL_META_RE = re.compile(r"[;&|`$]|\$\(|>>?|<")
_SENSITIVE_BROWSER_RE = re.compile(
    r"(결제|구매|송금|삭제|탈퇴|주문|로그인|제출|발송|전송|예약확정|submit|checkout|delete|payment|login|sign.?in|transfer|purchase)",
    re.IGNORECASE,
)
_L0_EXACT = frozenset({
    "memory_search", "web_search", "web_read", "get_location", "system_status",
    "secret_list", "workspace_grep", "hub_status", "hub_pulse", "hub_inbox", "hub_feed_read",
})
_L1_EXACT = frozenset({"memory_save", "skill_upsert"})
_L2_HUB_EXACT = frozenset({"hub_feed_post", "hub_ack", "hub_status_update", "hub_ufq_claim"})


def _is_safe_readonly_cmd(cmd: str) -> bool:
    s = (cmd or "").strip()
    if not s:
        return True
    if _SHELL_META_RE.search(s):
        return False
    parts = s.split()
    head = parts[0]
    if head in _SAFE_SHELL_HEADS:
        return True
    if head == "git" and len(parts) >= 2 and parts[1] in ("status", "log", "diff", "show"):
        return True
    return False


def classify_action_risk(tool_name: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
    """Classify an action by actual side effects into L0/L1/L2/L3 with target/impact/rollback metadata."""
    name = str(tool_name or "").strip()
    p = params if isinstance(params, dict) else {}
    lower = name.lower()

    if lower in _L0_EXACT or lower.endswith(("_read", "_get", "_list", "_search", "_inspect")):
        return {"risk_level": "L0", "reason": "pure_read", "target": name, "impact": "No state mutation (read-only)", "rollback": "not_required", "requires_hitl": False}

    if lower in ("shell_exec", "bash", "exec", "run_command"):
        cmd = str(p.get("cmd") or p.get("command") or "").strip()
        if _is_safe_readonly_cmd(cmd):
            return {"risk_level": "L0", "reason": "shell_read_only", "target": cmd[:140] or name, "impact": "Read-only sandbox command", "rollback": "not_required", "requires_hitl": False}
        if _DESTRUCTIVE_SHELL_RE.search(cmd):
            return {"risk_level": "L3", "reason": "shell_destructive_or_external", "target": cmd[:140], "impact": "May delete files, kill processes, modify system, or send external data", "rollback": "Backup required prior to execution (may be irreversible)", "requires_hitl": True}
        return {"risk_level": "L2", "reason": "shell_sandbox_write", "target": cmd[:140], "impact": "Mutating command inside isolated sandbox", "rollback": "Restore/clean sandbox workspace", "requires_hitl": False}

    if lower in ("browser_run", "browser"):
        goal = str(p.get("goal") or p.get("url") or "")
        has_secrets = bool(p.get("secret_refs"))
        if has_secrets or _SENSITIVE_BROWSER_RE.search(goal):
            return {"risk_level": "L3", "reason": "browser_with_credentials" if has_secrets else "browser_sensitive_external", "target": goal[:140] or name, "impact": "External login, submission, transfer, payment, or deletion", "rollback": "External side effects may be irreversible", "requires_hitl": True}
        return {"risk_level": "L2", "reason": "browser_navigation", "target": goal[:140] or name, "impact": "Isolated browser navigation", "rollback": "Close browser session", "requires_hitl": False}

    if lower in ("schedule_manage", "schedule"):
        act = str(p.get("action") or "list").lower()
        if act == "list":
            return {"risk_level": "L0", "reason": "schedule_read", "target": "routines", "impact": "Read-only routine listing", "rollback": "not_required", "requires_hitl": False}
        if act == "delete":
            return {"risk_level": "L3", "reason": "schedule_delete", "target": str(p.get("id") or "routine"), "impact": "Permanent deletion of scheduled routine", "rollback": "Recreate routine manually", "requires_hitl": True}
        return {"risk_level": "L1", "reason": f"schedule_{act}", "target": str(p.get("name") or p.get("id") or "routine"), "impact": "Create/pause/resume local routine", "rollback": "Toggle or delete in routines", "requires_hitl": False}

    if lower == "workspace_doc":
        act = str(p.get("action") or "list").lower()
        if act in ("list", "read"):
            return {"risk_level": "L0", "reason": "workspace_read", "target": str(p.get("path") or "workspace"), "impact": "Read-only document access", "rollback": "not_required", "requires_hitl": False}
        return {"risk_level": "L1", "reason": "workspace_write", "target": str(p.get("path") or "workspace"), "impact": "Local reversible document update", "rollback": "Restore previous document content", "requires_hitl": False}

    if lower in _L1_EXACT:
        return {"risk_level": "L1", "reason": "local_reversible_write", "target": str(p.get("slug") or name), "impact": "Local reversible state update", "rollback": "Edit or remove entry", "requires_hitl": False}

    if lower in _L2_HUB_EXACT:
        return {"risk_level": "L2", "reason": "master_approved_hub_action", "target": name, "impact": "Approved built-in Hub coordination action", "rollback": "Follow-up update or audit review", "requires_hitl": False}

    if lower.endswith(("_delete", "_drop", "_transfer", "_charge", "_send", "_pay")):
        return {"risk_level": "L3", "reason": "destructive_or_external_suffix", "target": name, "impact": "Destructive, financial, or outbound external operation", "rollback": "May be irreversible; require explicit HITL approval", "requires_hitl": True}

    return {"risk_level": "L2", "reason": "default_mutating_action", "target": name, "impact": "Action may modify external or local state", "rollback": "Verify state manually", "requires_hitl": False}
