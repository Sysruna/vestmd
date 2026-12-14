# SPDX-License-Identifier: Apache-2.0
"""RFC 8785 (JCS) deterministic JSON canonicalization and SHA-256 digesting."""
from __future__ import annotations

import hashlib
import json
from typing import Any


def canonicalize_jcs(obj: Any) -> str:
    """Serialize JSON deterministically per RFC 8785 (sorted keys, compact separators, ensure_ascii=False)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def compute_params_digest(
    tool_name: str,
    action: str,
    canonical_resource_uri: str,
    canonical_params: dict[str, Any],
) -> str:
    """Bind full (tool_name, action, canonical_resource_uri, canonical_params) tuple to prevent cross-tool substitution."""
    payload = {
        "action": action,
        "canonical_params": canonical_params,
        "canonical_resource_uri": canonical_resource_uri,
        "tool_name": tool_name,
    }
    return hashlib.sha256(canonicalize_jcs(payload).encode("utf-8")).hexdigest()
