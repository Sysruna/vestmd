# SPDX-License-Identifier: Apache-2.0
"""Strict VEST.md frontmatter + Markdown parser and schema validator."""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

REQUIRED_KEYS = {
    "spec_version", "policy_id", "policy_version", "license", "risk_tier",
    "linked_role_ids", "default_ttl_sec", "max_ttl_sec", "max_calls",
    "quota_mode", "max_delegation_depth", "max_fanout_per_session",
    "holder_binding", "capability_to_tool_map", "forbid_tools",
    "resource_scope_rules", "param_guards", "hitl_step_up_rules",
    "revocation_mode", "closure_barriers", "fail_mode", "compliance_profile",
}

ROLE_URN_RE = re.compile(r"^urn:rolemd:global:[0-9]{4}:[a-z0-9-]+$")
POLICY_ID_RE = re.compile(r"^vest-[a-z0-9-]+$")


@dataclass(frozen=True)
class VestPolicy:
    policy_id: str
    raw_frontmatter: dict[str, Any]
    body_markdown: str
    policy_digest: str
    source_path: str

    def allowed_tools(self) -> set[str]:
        tools: set[str] = set()
        for cap_tools in (self.raw_frontmatter.get("capability_to_tool_map") or {}).values():
            tools.update(cap_tools)
        return tools

    def forbidden_tools(self) -> set[str]:
        return set(self.raw_frontmatter.get("forbid_tools") or [])

    def hitl_rule_for_tool(self, tool_name: str) -> dict[str, Any] | None:
        for rule in self.raw_frontmatter.get("hitl_step_up_rules") or []:
            if tool_name in (rule.get("tools") or []):
                return rule
        return None


def parse_vest_markdown(text: str, source_path: str = "<memory>") -> VestPolicy:
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        raise ValueError(f"{source_path}: missing opening YAML frontmatter delimiter '---'")
    end_idx = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            end_idx = idx
            break
    if end_idx is None:
        raise ValueError(f"{source_path}: missing closing YAML frontmatter delimiter '---'")

    fm_text = "\n".join(lines[1:end_idx])
    body = "\n".join(lines[end_idx + 1:]).strip()
    data = yaml.safe_load(fm_text)
    if not isinstance(data, dict):
        raise ValueError(f"{source_path}: frontmatter must be a YAML mapping")

    validate_policy_dict(data, source_path=source_path)
    digest = hashlib.sha256(fm_text.encode("utf-8")).hexdigest()
    return VestPolicy(
        policy_id=data["policy_id"],
        raw_frontmatter=data,
        body_markdown=body,
        policy_digest=digest,
        source_path=source_path,
    )


def validate_policy_dict(data: dict[str, Any], source_path: str = "<memory>") -> None:
    missing = REQUIRED_KEYS - set(data.keys())
    if missing:
        raise ValueError(f"{source_path}: missing required keys: {sorted(missing)}")
    if data["spec_version"] != "vestmd/v1":
        raise ValueError(f"{source_path}: spec_version must be 'vestmd/v1'")
    if not POLICY_ID_RE.match(str(data["policy_id"])):
        raise ValueError(f"{source_path}: invalid policy_id '{data['policy_id']}'")
    if data["license"] not in ("Apache-2.0 OR CC-BY-4.0", "Apache-2.0"):
        raise ValueError(f"{source_path}: invalid license '{data['license']}'")
    if data["default_ttl_sec"] > data["max_ttl_sec"]:
        raise ValueError(f"{source_path}: default_ttl_sec exceeds max_ttl_sec")
    if data["holder_binding"] not in ("dpop_required", "mtls_required"):
        raise ValueError(f"{source_path}: holder_binding must be dpop_required or mtls_required")
    if data["fail_mode"] != "fail_closed":
        raise ValueError(f"{source_path}: fail_mode must be 'fail_closed'")
    if not (0 <= data["max_delegation_depth"] <= 5):
        raise ValueError(f"{source_path}: max_delegation_depth must be between 0 and 5")
    roles = data.get("linked_role_ids") or []
    if not roles:
        raise ValueError(f"{source_path}: linked_role_ids must be non-empty")
    for role_id in roles:
        if not ROLE_URN_RE.match(str(role_id)):
            raise ValueError(f"{source_path}: invalid rolemd URN '{role_id}'")
    cp = data.get("compliance_profile") or {}
    if cp.get("audit_schema") != "vestmd.audit.v1+ietf-aims-11":
        raise ValueError(f"{source_path}: compliance_profile.audit_schema must be vestmd.audit.v1+ietf-aims-11")
    if int(cp.get("retention_months", 0)) < 6:
        raise ValueError(f"{source_path}: retention_months must be >= 6")
    if cp.get("pii_pseudonymization") is not True:
        raise ValueError(f"{source_path}: pii_pseudonymization must be true")


def load_policies_dir(policies_dir: str | Path) -> dict[str, VestPolicy]:
    root = Path(policies_dir)
    policies: dict[str, VestPolicy] = {}
    for path in sorted(root.glob("*.vest.md")):
        policy = parse_vest_markdown(path.read_text(encoding="utf-8"), source_path=str(path))
        if policy.policy_id in policies:
            raise ValueError(f"Duplicate policy_id: {policy.policy_id}")
        policies[policy.policy_id] = policy
    return policies
