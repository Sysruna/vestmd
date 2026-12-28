# SPDX-License-Identifier: Apache-2.0
"""Public-suffix eTLD+1 boundary guard for domain allowlists and cookie isolation."""
from __future__ import annotations

PUBLIC_SUFFIXES = frozenset({
    "github.io", "gitlab.io", "pages.dev", "vercel.app", "netlify.app", "workers.dev",
    "co.kr", "or.kr", "go.kr", "ac.kr", "ne.kr", "re.kr",
    "co.uk", "org.uk", "gov.uk", "ac.uk", "com.au", "net.au", "org.au", "co.jp", "ne.jp",
})

def registrable_domain(host: str) -> str:
    h = str(host or "").strip().lower().rstrip(".")
    parts = [p for p in h.split(".") if p]
    if len(parts) < 2:
        return h
    if len(parts) >= 3 and ".".join(parts[-2:]) in PUBLIC_SUFFIXES:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])

def is_safe_wildcard_domain(pattern: str) -> bool:
    p = str(pattern or "").strip().lower().rstrip(".")
    if not p or p == "*":
        return False
    if p.startswith("*."):
        base = p[2:]
        if not base or "." not in base or base in PUBLIC_SUFFIXES:
            return False
    return True
