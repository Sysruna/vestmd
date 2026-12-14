---
# SPDX-License-Identifier: Apache-2.0 OR CC-BY-4.0
spec_version: "vestmd/v1"
policy_id: "vest-data-sql-readonly"
policy_version: "1.0.0"
license: "Apache-2.0 OR CC-BY-4.0"
risk_tier: "tier-2-sensitive-read"
linked_role_ids:
  - "urn:rolemd:global:2521:data-platform-engineer"
  - "urn:rolemd:global:1221:marketing-growth-lead"
  - "urn:rolemd:global:2511:product-manager"
default_ttl_sec: 600
max_ttl_sec: 1200
max_calls: 25
quota_mode: "shared_root_epoch"
max_delegation_depth: 1
max_fanout_per_session: 2
holder_binding: "dpop_required"
capability_to_tool_map:
  data.query:
    - "postgres.pg_readonly"
    - "postgres.list_schemas"
    - "postgres.describe_table"
forbid_tools:
  - "postgres.pg_exec"
  - "postgres.pg_kill"
  - "shell.exec"
resource_scope_rules:
  allowed_schemas: ["analytics", "public"]
  max_response_bytes: 16777216
param_guards:
  - tool_pattern: 'postgres\.pg_readonly'
    guard_type: "sql_ast_readonly"
    max_limit: 1000
    deny_columns: ["ssn", "resident_id", "password_hash", "secret_key"]
    deny_functions: ["pg_read_file", "pg_ls_dir", "dblink", "dblink_exec", "nextval", "setval", "pg_terminate_backend"]
hitl_step_up_rules: []
revocation_mode: "epoch_cascade_redis_lua"
closure_barriers:
  - "vestmd_epoch_store"
  - "proxy_pg_terminate_backend"
fail_mode: "fail_closed"
compliance_profile:
  audit_schema: "vestmd.audit.v1+ietf-aims-11"
  retention_months: 36
  pii_pseudonymization: true
---
# Read-Only PostgreSQL Analytics Policy (`vest-data-sql-readonly`)

Enforces strict single-statement AST-parsed `SELECT` queries only. Blocks CTE writes, `COPY ... TO PROGRAM`, `SET TRANSACTION READ WRITE`, PII columns, and unsafe PostgreSQL functions. On revocation, the credential proxy must terminate active TCP sessions via `pg_terminate_backend(pid)`.
