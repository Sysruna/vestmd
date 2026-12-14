---
# SPDX-License-Identifier: Apache-2.0 OR CC-BY-4.0
spec_version: "vestmd/v1"
policy_id: "vest-finance-billing-readonly"
policy_version: "1.0.0"
license: "Apache-2.0 OR CC-BY-4.0"
risk_tier: "tier-2-financial-read"
linked_role_ids:
  - "urn:rolemd:global:1211:chief-financial-officer"
  - "urn:rolemd:global:2411:tax-accounting-support"
default_ttl_sec: 600
max_ttl_sec: 900
max_calls: 20
quota_mode: "shared_root_epoch"
max_delegation_depth: 0
max_fanout_per_session: 0
holder_binding: "dpop_required"
capability_to_tool_map:
  billing.read:
    - "stripe.list_customers"
    - "stripe.list_invoices"
    - "stripe.list_payment_intents"
    - "stripe.list_subscriptions"
    - "stripe.retrieve_balance"
    - "stripe.list_disputes"
forbid_tools:
  - "stripe.create_refund"
  - "stripe.cancel_subscription"
  - "stripe.finalize_invoice"
  - "stripe.treasury_transfer"
  - "shell.exec"
resource_scope_rules:
  max_pagination_pages: 5
param_guards: []
hitl_step_up_rules:
  - tools: ["stripe.create_small_refund"]
    quorum: 1
    approval_ttl_sec: 180
    binding_alg: "rfc8785-jcs-sha256"
    single_use: true
    state_witness_fields: ["charge.id", "charge.amount_refunded"]
    ui_automation_bias_guard: true
revocation_mode: "epoch_cascade_redis_lua"
closure_barriers:
  - "vestmd_epoch_store"
  - "proxy_stripe_session_close"
fail_mode: "fail_closed"
compliance_profile:
  audit_schema: "vestmd.audit.v1+ietf-aims-11"
  retention_months: 36
  pii_pseudonymization: true
---
# Financial & Billing Read-Only Policy (`vest-finance-billing-readonly`)

Zero sub-agent delegation (`max_delegation_depth: 0`). Permits read-only Stripe reconciliation and blocks refunds, subscription cancellations, and Treasury transfers.
