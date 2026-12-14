---
# SPDX-License-Identifier: Apache-2.0 OR CC-BY-4.0
spec_version: "vestmd/v1"
policy_id: "vest-highrisk-legal-med-hitl"
policy_version: "1.0.0"
license: "Apache-2.0 OR CC-BY-4.0"
risk_tier: "tier-4-highrisk-regulated"
linked_role_ids:
  - "urn:rolemd:global:2611:legal-research-support"
  - "urn:rolemd:global:2211:clinical-info-support"
  - "urn:rolemd:global:2421:ai-compliance-auditor"
default_ttl_sec: 300
max_ttl_sec: 600
max_calls: 10
quota_mode: "shared_root_epoch"
max_delegation_depth: 0
max_fanout_per_session: 0
holder_binding: "dpop_required"
capability_to_tool_map:
  regulated.read:
    - "fhir.patient_read_deidentified"
    - "fhir.observation_list"
    - "dms.document_read"
  regulated.draft:
    - "dms.draft_redline_local"
forbid_tools:
  - "fhir.bulk_export"
  - "dms.external_submit_unapproved"
  - "shell.exec"
resource_scope_rules:
  deidentified_only: true
param_guards: []
hitl_step_up_rules:
  - tools: ["dms.submit_external_filing", "fhir.propose_clinical_order"]
    quorum: 2
    approval_ttl_sec: 120
    binding_alg: "rfc8785-jcs-sha256"
    single_use: true
    state_witness_fields: ["document.version_hash"]
    ui_automation_bias_guard: true
revocation_mode: "epoch_cascade_redis_lua"
closure_barriers:
  - "vestmd_epoch_store"
  - "proxy_regulated_egress_block"
fail_mode: "fail_closed"
compliance_profile:
  audit_schema: "vestmd.audit.v1+ietf-aims-11"
  retention_months: 36
  pii_pseudonymization: true
---
# High-Risk Legal, Clinical & Compliance Policy (`vest-highrisk-legal-med-hitl`)

Designed for EU AI Act Art. 12/14 high-risk oversight and Korean PIPA strict access control. Zero delegation, 5-minute default TTL, de-identified read/local-draft only, and 2-person Quorum HITL for any external filing or clinical action proposal.
