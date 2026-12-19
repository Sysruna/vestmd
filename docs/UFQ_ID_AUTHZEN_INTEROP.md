<!--
SPDX-FileCopyrightText: 2026 Sysruna
SPDX-License-Identifier: Apache-2.0
-->

# Optional Interoperability: AuthZEN 1.0 Edge Gateways (e.g., UFQ-ID)

`vestmd` remains a standalone JIT least-privilege delegation engine with zero required dependency on external transport layers.

When paired with an AuthZEN 1.0 compatible ingress gateway (such as `Sysruna/ufq-id`), separation of concerns stays strict:

1. **Ingress Gateway (Authentication)**: Verifies one-time dynamic identifiers (`ufq1_...`) and advances the ratchet state atomically (`200` / `401` / `422`).
2. **`vestmd` PDP (Authorization)**: Evaluates the AuthZEN 1.0 `{ subject, action, resource, context }` decision against active `VEST.md` leases, parameter guards, and cascade revocation state (`200` / `403`).

Neither component shares private seeds or signing keys; integration happens exclusively over standard AuthZEN 1.0 JSON payloads.
