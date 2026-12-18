---
# SPDX-License-Identifier: Apache-2.0 OR CC-BY-4.0
spec_version: "vestmd/v1"
policy_id: "vest-github-code-pr"
policy_version: "1.0.0"
license: "Apache-2.0 OR CC-BY-4.0"
risk_tier: "tier-3-write"
linked_role_ids:
  - "urn:rolemd:global:2512:software-developer"
  - "urn:rolemd:global:1330:chief-technology-officer"
default_ttl_sec: 900
max_ttl_sec: 1800
max_calls: 30
quota_mode: "shared_root_epoch"
max_delegation_depth: 2
max_fanout_per_session: 4
holder_binding: "dpop_required"
capability_to_tool_map:
  code.read:
    - "github.get_file_contents"
    - "github.issue_read"
  code.write:
    - "github.create_or_update_file"
    - "github.push_files"
  pr.create:
    - "github.create_pull_request"
forbid_tools:
  - "github.delete_repository"
  - "github.delete_file"
  - "shell.exec"
resource_scope_rules:
  allowed_repos: ["org/app-*", "Sysruna/**"]
  allowed_branches: ["agent/*"]
  forbidden_branches: ["main", "master", "release/*"]
param_guards:
  - tool_pattern: 'github\.(create_or_update_file|push_files)'
    guard_type: "canonical_path_and_git"
    allow_paths: ["src/**", "tests/**", "docs/**"]
    deny_paths: [".github/workflows/**", ".git/**", ".env*", "**/*.pem", "**/*.key", ".vscode/**"]
    reject_git_modes: ["120000", "160000"]
    reject_force_refspec: true
hitl_step_up_rules:
  - tools: ["github.merge_pull_request", "github.update_pull_request_branch"]
    quorum: 1
    approval_ttl_sec: 180
    binding_alg: "rfc8785-jcs-sha256"
    single_use: true
    state_witness_fields: ["pull_request.head_sha", "pull_request.base_ref"]
    ui_automation_bias_guard: true
revocation_mode: "epoch_cascade_redis_lua"
closure_barriers:
  - "vestmd_epoch_store"
  - "proxy_github_iat_revoke"
fail_mode: "fail_closed"
compliance_profile:
  audit_schema: "vestmd.audit.v1+ietf-aims-11"
  retention_months: 36
  pii_pseudonymization: true
---
# GitHub Code & PR Least-Privilege Policy (`vest-github-code-pr`)

Allows coding agents to read repositories, commit to `agent/*` branches under `src/**`, `tests/**`, and `docs/**`, and open pull requests. Direct pushes to protected branches, workflow/hook tampering, symlink commits (`120000`), and repository deletions are hard-denied. Merging requires single-use HITL approval bound to `pull_request.head_sha`.
