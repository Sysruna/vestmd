---
# SPDX-License-Identifier: Apache-2.0 OR CC-BY-4.0
spec_version: "vestmd/v1"
policy_id: "vest-infra-k8s-readonly-triage"
policy_version: "1.0.0"
license: "Apache-2.0 OR CC-BY-4.0"
risk_tier: "tier-2-4-infra-triage"
linked_role_ids:
  - "urn:rolemd:global:2529:security-appsec-auditor"
  - "urn:rolemd:global:2529:read-only-infra-auditor"
  - "urn:rolemd:global:1330:chief-technology-officer"
default_ttl_sec: 600
max_ttl_sec: 1200
max_calls: 30
quota_mode: "shared_root_epoch"
max_delegation_depth: 1
max_fanout_per_session: 2
holder_binding: "dpop_required"
capability_to_tool_map:
  infra.triage:
    - "k8s.pods_list"
    - "k8s.pods_get"
    - "k8s.pods_log"
    - "k8s.events_list"
    - "k8s.nodes_top"
    - "k8s.namespaces_list"
forbid_tools:
  - "k8s.secrets_get"
  - "k8s.configmaps_get_sensitive"
  - "k8s.pods_exec"
  - "k8s.pods_delete"
  - "k8s.helm_uninstall"
  - "k8s.rbac_update"
  - "shell.exec"
resource_scope_rules:
  allowed_namespaces: ["staging-*", "prod-app-*"]
param_guards:
  - tool_pattern: 'cli\.run_typed'
    guard_type: "argv_typed"
    allowed_binaries: ["kubectl"]
    allowed_subcommands: ["get", "describe", "logs", "top"]
    deny_env_prefixes: ["LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "PGOPTIONS", "BASH_ENV"]
hitl_step_up_rules:
  - tools: ["k8s.deployment_restart", "k8s.deployment_scale"]
    quorum: 1
    approval_ttl_sec: 180
    binding_alg: "rfc8785-jcs-sha256"
    single_use: true
    state_witness_fields: ["cluster", "namespace", "deployment.resourceVersion"]
    ui_automation_bias_guard: true
revocation_mode: "epoch_cascade_redis_lua"
closure_barriers:
  - "vestmd_epoch_store"
  - "proxy_k8s_sa_token_revoke"
fail_mode: "fail_closed"
compliance_profile:
  audit_schema: "vestmd.audit.v1+ietf-aims-11"
  retention_months: 36
  pii_pseudonymization: true
---
# Kubernetes Read-Only Incident Triage Policy (`vest-infra-k8s-readonly-triage`)

Permits diagnostic pod/event/node inspection within `staging-*` and `prod-app-*` namespaces. Hard-denies Secret reads, `pods_exec`, `pods_delete`, Helm uninstalls, and RBAC changes.
