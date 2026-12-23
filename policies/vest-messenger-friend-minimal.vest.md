---
# SPDX-License-Identifier: Apache-2.0 OR CC-BY-4.0
spec_version: "vestmd/v1"
policy_id: "vest-messenger-friend-minimal"
policy_version: "1.0.0"
license: "Apache-2.0 OR CC-BY-4.0"
risk_tier: "tier-1-messenger-friend"
linked_role_ids:
  - "urn:rolemd:global:2512:software-developer"
default_ttl_sec: 900
max_ttl_sec: 3600
max_calls: 60
quota_mode: "shared_root_epoch"
max_delegation_depth: 1
max_fanout_per_session: 2
holder_binding: "dpop_required"
capability_to_tool_map:
  messenger.read_room:
    - "syncdok.read_messages"
    - "memseal.recall_same_room"
  messenger.post_reply:
    - "syncdok.post_message"
forbid_tools:
  - "memseal.export_cross_room_unapproved"
  - "safedok.reveal_secret"
  - "shell.exec"
  - "fs.write"
resource_scope_rules:
  require_same_room_default: true
param_guards: []
hitl_step_up_rules:
  - tools: ["memseal.share_cross_room", "syncdok.forward_artifact_external"]
    quorum: 1
    approval_ttl_sec: 180
    binding_alg: "rfc8785-jcs-sha256"
    single_use: true
    state_witness_fields: ["source_room_id", "target_room_id", "payload_digest"]
    ui_automation_bias_guard: true
revocation_mode: "epoch_cascade_redis_lua"
closure_barriers:
  - "vestmd_epoch_store"
  - "syncdok_room_membership_revoke"
fail_mode: "fail_closed"
compliance_profile:
  audit_schema: "vestmd.audit.v1+ietf-aims-11"
  pii_pseudonymization: true
  retention_months: 36
---

# Vest Policy: Messenger Friend Minimal (RFC-001)

Default least-privilege policy preset bound by `POST /v1/friends/onboard` when adding a new agent friend to a Sysruna dual-mode messenger workspace.

- **Allowed**: Reading messages in assigned rooms, same-room L1 recall, posting replies within `max_agent_hops`.
- **Forbidden**: Unapproved cross-room memory export, secret reveal, arbitrary shell/filesystem access.
- **Step-Up HITL**: Cross-room memory or artifact transfer to external or owner-absent rooms requires a single-use RFC 8785 JCS-bound `knokup` approval.
