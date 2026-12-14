---
# SPDX-License-Identifier: Apache-2.0 OR CC-BY-4.0
spec_version: "vestmd/v1"
policy_id: "vest-web-research-sandbox"
policy_version: "1.0.0"
license: "Apache-2.0 OR CC-BY-4.0"
risk_tier: "tier-0-1-public-read"
linked_role_ids:
  - "urn:rolemd:global:1120:chief-executive-officer"
  - "urn:rolemd:global:2166:ux-product-designer"
  - "urn:rolemd:global:1221:marketing-growth-lead"
  - "urn:rolemd:global:2511:product-manager"
default_ttl_sec: 900
max_ttl_sec: 1800
max_calls: 50
quota_mode: "shared_root_epoch"
max_delegation_depth: 2
max_fanout_per_session: 4
holder_binding: "dpop_required"
capability_to_tool_map:
  web.read:
    - "web.fetch_url"
    - "web.search"
forbid_tools:
  - "shell.exec"
  - "code.write"
resource_scope_rules:
  max_response_bytes: 10485760
param_guards:
  - tool_pattern: 'web\.fetch_url'
    guard_type: "ssrf_dns_pin"
    allowed_schemes: ["https"]
    allow_redirects: false
    block_private_ips: true
    block_imds: true
hitl_step_up_rules: []
revocation_mode: "epoch_cascade_redis_lua"
closure_barriers:
  - "vestmd_epoch_store"
fail_mode: "fail_closed"
compliance_profile:
  audit_schema: "vestmd.audit.v1+ietf-aims-11"
  retention_months: 36
  pii_pseudonymization: true
---
# Public Web Research Sandbox Policy (`vest-web-research-sandbox`)

Strictly read-only HTTPS web fetch and search with zero credentials. Enforces SSRF DNS pinning, blocks cloud IMDS (`169.254.169.254`, `fd00:ec2::254`, `100.100.100.200`, `168.63.129.16`), RFC 1918/IPv6 ULA ranges, `file://` schemes, and HTTP 302 redirects.
