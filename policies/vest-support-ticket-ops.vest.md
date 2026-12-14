---
# SPDX-License-Identifier: Apache-2.0 OR CC-BY-4.0
spec_version: "vestmd/v1"
policy_id: "vest-support-ticket-ops"
policy_version: "1.0.0"
license: "Apache-2.0 OR CC-BY-4.0"
risk_tier: "tier-2-3-support-ops"
linked_role_ids:
  - "urn:rolemd:global:3512:customer-support-lead"
  - "urn:rolemd:global:1212:human-resources-manager"
default_ttl_sec: 900
max_ttl_sec: 1800
max_calls: 40
quota_mode: "shared_root_epoch"
max_delegation_depth: 1
max_fanout_per_session: 2
holder_binding: "dpop_required"
capability_to_tool_map:
  support.read:
    - "zendesk.get_ticket"
    - "zendesk.search_tickets"
    - "jira.issue_read"
  support.internal_note:
    - "zendesk.add_ticket_comment"
    - "jira.add_internal_comment"
forbid_tools:
  - "zendesk.delete_ticket"
  - "zendesk.update_user_role"
  - "zendesk.update_trigger"
  - "shell.exec"
resource_scope_rules:
  require_internal_comment: true
param_guards:
  - tool_pattern: 'zendesk\.add_ticket_comment'
    guard_type: "ticket_internal_only"
    require_public_false: true
hitl_step_up_rules:
  - tools: ["zendesk.send_public_reply", "zendesk.merge_tickets"]
    quorum: 1
    approval_ttl_sec: 180
    binding_alg: "rfc8785-jcs-sha256"
    single_use: true
    state_witness_fields: ["ticket.updated_at"]
    ui_automation_bias_guard: true
revocation_mode: "epoch_cascade_redis_lua"
closure_barriers:
  - "vestmd_epoch_store"
  - "proxy_zendesk_oauth_revoke"
fail_mode: "fail_closed"
compliance_profile:
  audit_schema: "vestmd.audit.v1+ietf-aims-11"
  retention_months: 36
  pii_pseudonymization: true
---
# Customer Support & Ticket Triage Policy (`vest-support-ticket-ops`)

Mitigates Zendesk `tickets:write` destructive bundling by enforcing `public: false` internal notes only and hard-denying ticket deletion or role/trigger mutations. External customer replies require HITL bound to `ticket.updated_at`.
