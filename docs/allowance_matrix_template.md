# Automation Allowance-Matrix Template

> **Status:** Policy modeling template only. Grants no runtime, network, credential, or change-execution authority.

## 1. Fail-Closed Classification Taxonomy

Assign exactly one classification to every envelope dimension. **Technical availability is never authorization.**

| Classification | Execution Permitted? | Required Handling |
| :--- | :--- | :--- |
| `explicitly_permitted` | Yes (within allowlisted scope) | Cite authoritative policy locator, owner, and audit sink |
| `conditional` | Only when all preconditions pass | Declare `required_preconditions`; any unmet condition fails closed |
| `approval_required` | No (until distinct signed approval recorded) | Require `approver_id` distinct from `requester_id` and `executor_id` (case-insensitive), bound to `request_id`, `request_hash`, `policy_hash`, `decision_hash`, and HMAC-SHA256 `signature` |
| `prohibited` | No | Hard deny; no fallback interface permitted |
| `unknown` | **No (fail closed)** | Default state prior to written policy verification |
| `policy_conflict` | **No (fail closed)** | Cite conflicting policy locators and escalate to policy owner |

## 2. Three-Tier Interface Boundary

| Tier | Interface Class | Guidance | Default When Undocumented |
| :--- | :--- | :--- | :--- |
| **Tier 1 (Preferred)** | `native_api` | Typed vendor REST/SDK APIs or approved tool connectors using least-privilege scoped service identities and native audit logs | `unknown` → fail closed |
| **Tier 2** | `workflow_orchestration` | Deterministic runbooks, CI/CD pipelines, and ticket/service-request queues; treat external metadata strictly as untrusted data | `unknown` → fail closed |
| **Tier 3** | `approved_ui_connector` | Authorized accessibility/DOM or RPA connectors inside a managed environment when no native API exists | `approval_required` / `unknown` → fail closed |

Any unlisted interface tier is rejected automatically.

## 3. Canonical Envelope Skeleton (YAML / JSON)

```yaml
envelope_id: "ENV-TEMPLATE-000"
status: "DRAFT_DOCUMENTATION_ONLY"
review_date_utc: "YYYY-MM-DD"
policy_sources:
  - doc_ref: "<approved policy or standard locator>"
    version_or_hash: "<version or sha256>"
role_separation:
  requester: "<operator role or principal>"
  approver: "<distinct approver role or principal>"
  executor: "<dedicated least-privilege service identity>"
  independent_verifier: "<distinct audit reviewer role>"
emergency_stop:
  kill_switch_mechanism: "<token revoke / IAM disable / queue pause / flag file>"
  exception_escalation_owner: "<security or platform owner role>"
  max_blast_radius: "<bounded operational scope>"
dimensions:
  identity: "unknown"
  interface: "unknown"
  data_classification: "unknown"
  destination: "unknown"
  operation: "unknown"
  environment: "unknown"
  autonomy: "unknown"
  audit_requirements: "unknown"
allowed_operations:
  - "read"
allowed_environments:
  - "synthetic_lab"
allowed_interface_tiers:
  - "native_api"
allowed_data_classifications:
  - "synthetic"
allowed_destinations:
  - "http://127.0.0.1:8080/api/v1/mft/transfers/summary"
required_preconditions: []
```

## 4. Eight-Dimension Allowance Matrix

| Dimension | Key | Scope Enforced | Authoritative Policy Locator | Default | Fail-Closed Check |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **1. Identity** | `identity` | Requester, executor, ephemeral instance ID, TTL, role separation | `<policy ref>` | `unknown` | Deny if unbound, expired, or self-approved |
| **2. Interface** | `interface` | `allowed_interface_tiers` (`native_api`, `workflow_orchestration`, `approved_ui_connector`) | `<policy ref>` | `unknown` | Deny if tier unlisted or undocumented |
| **3. Data Classification** | `data_classification` | `allowed_data_classifications` (`synthetic`, `public`, `control_plane_metadata`, `internal`, `confidential`, `restricted`) | `<policy ref>` | `unknown` | Hard-deny `data_plane_payload` and unlisted classes |
| **4. Destination** | `destination` | `allowed_destinations` (`127.0.0.1` in lab mode; `https://` required for `APPROVED_INTERNAL`) | `<policy ref>` | `unknown` | Deny any unlisted URI or plaintext non-loopback HTTP |
| **5. Operation** | `operation` | `allowed_operations` (`read`, `retry_transfer`, `rotate_certificate`, etc.) | `<policy ref>` | `unknown` | Deny unlisted or escalated verbs |
| **6. Environment** | `environment` | `allowed_environments` (`synthetic_lab`, `dev`, `staging`, `prod`) | `<policy ref>` | `unknown` | Deny cross-environment requests |
| **7. Autonomy** | `autonomy` | Human-in-the-loop vs. approval-gated vs. bounded scheduled execution + kill switch | `<policy ref>` | `unknown` | Freeze/deny when kill switch triggers |
| **8. Audit Requirements** | `audit_requirements` | Hash-chained JSONL ledger, self-hashed receipt, single-use `request_id` replay guard | `<policy ref>` | `unknown` | Deny duplicate `request_id` or tampered hashes |

## 5. Companion Schema & Reference Evaluator

- JSON Schema: [`schemas/allowance_envelope.schema.json`](../schemas/allowance_envelope.schema.json)
- Reference Evaluator: [`src/eft_policy_kit/allowance_evaluator.py`](../src/eft_policy_kit/allowance_evaluator.py)
- Deterministic Test Suite: [`tests/test_allowance_evaluator.py`](../tests/test_allowance_evaluator.py)
