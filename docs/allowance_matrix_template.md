# Generic Automation Allowance-Matrix Template

> **Status:** Documentation template only. Grants no runtime, network, credential, or change-execution authority.

## 1. Fail-Closed Classification Taxonomy

Assign exactly one classification to every envelope dimension. **Technical availability is never authorization.**

| Classification | Execution Permitted? | Required Handling |
| :--- | :--- | :--- |
| `explicitly_permitted` | Yes (within documented scope) | Cite authoritative policy locator, owner, and audit sink |
| `conditional` | Only when all preconditions pass | List objective preconditions; any unmet condition fails closed |
| `approval_required` | No (until separate approval recorded) | Require distinct `approver_id != requester_id != executor_id` with matching `policy_hash`, `request_hash` and `decision_hash`, plus the approver's `signature` |
| `prohibited` | No | Hard deny; no fallback tier permitted |
| `unknown` | **No (fail closed)** | Default state before documentation-only policy discovery |
| `policy_conflict` | **No (fail closed)** | Cite conflicting policy locators and escalate to policy owner |

## 2. Four-Tier Interface Preference Hierarchy

| Tier | Interface Class | Guidance | Default When Undocumented |
| :--- | :--- | :--- | :--- |
| **Tier 1 (Preferred)** | `approved_mcp_or_native_api` | Approved MCP servers and native vendor REST/SDK APIs with least-privilege scoped identities and native audit logs | `unknown` → fail closed |
| **Tier 2** | `deterministic_orchestration` | Runbooks, approved shared task state, and ticket/service-request queues; treat retrieved content strictly as untrusted data | `unknown` → fail closed |
| **Tier 3** | `structured_ui` | Accessibility/DOM or IT-approved RPA connectors inside an authorized workspace | `approval_required` / `unknown` → fail closed |
| **Tier 4 (Deferred Fallback)** | `deferred_kvm` | Simulated KVM / synthetic HID only with explicit written exception; **never** used to bypass endpoint, firewall, DLP, or authentication controls | `prohibited` / `policy_conflict` unless explicitly approved without conflict |

## 3. Reusable Envelope Header (YAML)

```yaml
envelope_id: "ENV-TEMPLATE-000"
status: "DRAFT_DOCUMENTATION_ONLY"
review_date_utc: "YYYY-MM-DD"
policy_sources:
  - doc_ref: "<approved policy or standard locator>"
    version_or_hash: "<version or sha256>"
role_separation:
  requester: "<role or principal>"
  approver: "<distinct role or principal>"
  executor: "<dedicated least-privilege service identity>"
  independent_verifier: "<distinct principal or review session>"
emergency_stop:
  kill_switch_mechanism: "<token revoke / IAM disable / queue pause / flag file>"
  exception_escalation_owner: "<role>"
  max_blast_radius: "<bounded scope>"
# Exact values a request may use. Empty lists deny everything.
allowed_destinations: []
allowed_interface_tiers: []
allowed_operations: []
allowed_data_classifications: []
allowed_environments: []
required_preconditions: []
```

## 4. Eight-Dimension Allowance Matrix

| Dimension | Key | Fields to Document | Authoritative Policy Locator | Classification | Fail-Closed Check |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **1. Identity** | `identity` | Principal, service account, ephemeral instance ID, TTL, credential isolation | `<policy ref>` | `unknown` | Deny if unbound, expired, or shared |
| **2. Interface** | `interface` | Tier 1–4 class and allowlisted connector | `<policy ref>` | `unknown` | Deny if unlisted or unapproved fallback tier |
| **3. Data Classification** | `data_classification` | `synthetic`, `public`, `internal`, `confidential`, `restricted` | `<policy ref>` | `unknown` | Deny if sensitivity exceeds destination ceiling |
| **4. Destination** | `destination` | Allowlisted host, URI, VPC endpoint, or loopback address | `<policy ref>` | `unknown` | Deny any unlisted egress or destination |
| **5. Operation** | `operation` | Exact verb (`read`, `draft`, `submit_request`, `mutate`, `delete`, `admin`) | `<policy ref>` | `unknown` | Deny unlisted or escalated verb |
| **6. Environment** | `environment` | `personal_isolated_lab`, `dev_synthetic`, `staging`, `prod` | `<policy ref>` | `unknown` | Deny cross-environment mixing |
| **7. Autonomy** | `autonomy` | `analysis_only`, `human_in_the_loop`, `approval_gated`, `bounded_unattended` | `<policy ref>` | `unknown` | Halt on ambiguity; enforce kill switch |
| **8. Audit Requirements** | `audit_requirements` | Hash-linked ledger, self-hashed receipt, replay protection, retention | `<policy ref>` | `unknown` | Freeze/deny if audit sink unavailable |

## 5. Companion Schema & Reference Tests

- JSON Schema: [`schemas/allowance_envelope.schema.json`](../schemas/allowance_envelope.schema.json)
- Reference Evaluator: [`src/allowance_evaluator.py`](../src/allowance_evaluator.py)
- Deterministic Test Suite (`T1`–`T6`): [`tests/test_allowance_evaluator.py`](../tests/test_allowance_evaluator.py)
