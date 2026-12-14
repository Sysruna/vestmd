# SPDX-License-Identifier: Apache-2.0
"""Atomic state backend (In-Memory thread-safe default + Redis Lua production contract)."""
from __future__ import annotations

import threading
import time
from typing import Any


class InMemoryStateStore:
    """Thread-safe single-process mirror of vestmd/lua/check_and_consume.lua and hitl_consume.lua."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._revoked_epochs: dict[str, float] = {}
        self._revoked_jtis: dict[str, float] = {}
        self._epoch_quota: dict[str, tuple[int, float]] = {}
        self._epoch_fanout: dict[str, int] = {}
        self._used_hitl: dict[str, float] = {}
        self._used_dpop: dict[str, float] = {}

    def _purge_expired(self, d: dict[str, float], now: float) -> None:
        expired = [k for k, exp in d.items() if exp <= now]
        for k in expired:
            del d[k]

    def revoke_epoch(self, root_epoch: str, ttl_sec: int = 3600) -> None:
        with self._lock:
            self._revoked_epochs[root_epoch] = time.time() + ttl_sec

    def revoke_jti(self, jti: str, ttl_sec: int = 3600) -> None:
        with self._lock:
            self._revoked_jtis[jti] = time.time() + ttl_sec

    def check_and_consume_quota(
        self,
        root_epoch: str,
        chain_ids: list[str],
        max_calls: int,
        ttl_sec: int,
    ) -> tuple[bool, str, int]:
        """Exact semantic equivalent of vestmd/lua/check_and_consume.lua."""
        now = time.time()
        with self._lock:
            self._purge_expired(self._revoked_epochs, now)
            self._purge_expired(self._revoked_jtis, now)

            if root_epoch in self._revoked_epochs:
                return False, "REVOKED_ROOT_EPOCH", 0

            for jti in chain_ids:
                if jti in self._revoked_jtis:
                    return False, "REVOKED_BRANCH_JTI", 0

            current, exp = self._epoch_quota.get(root_epoch, (0, now + ttl_sec))
            if exp <= now:
                current = 0
                exp = now + ttl_sec

            if current >= max_calls:
                return False, "QUOTA_EXCEEDED", current

            next_val = current + 1
            self._epoch_quota[root_epoch] = (next_val, exp)
            return True, "OK", next_val

    def increment_fanout(self, root_epoch: str, max_fanout: int) -> tuple[bool, int]:
        with self._lock:
            curr = self._epoch_fanout.get(root_epoch, 0)
            if curr >= max_fanout:
                return False, curr
            curr += 1
            self._epoch_fanout[root_epoch] = curr
            return True, curr

    def consume_hitl_once(self, approval_jti: str, ttl_sec: int = 300) -> bool:
        """Exact semantic equivalent of vestmd/lua/hitl_consume.lua (SET NX EX)."""
        now = time.time()
        with self._lock:
            self._purge_expired(self._used_hitl, now)
            if approval_jti in self._used_hitl:
                return False
            self._used_hitl[approval_jti] = now + ttl_sec
            return True

    def consume_dpop_jti(self, dpop_jti: str, ttl_sec: int = 60) -> bool:
        """RFC 9449 DPoP proof jti single-use replay protection within freshness window."""
        now = time.time()
        with self._lock:
            self._purge_expired(self._used_dpop, now)
            if dpop_jti in self._used_dpop:
                return False
            self._used_dpop[dpop_jti] = now + ttl_sec
            return True
