# Five-Zone × Eight-Dimension Trust-Zone Discovery Worksheet

> **Purpose:** Documentation-first worksheet for mapping automation permissions across distinct operational trust zones before enabling any control-plane integration.

**Legend (Fail-Closed):**
`EP` = `explicitly_permitted` · `COND` = `conditional` · `APPR` = `approval_required` · `PROH` = `prohibited` · `UNK` = `unknown` *(default until documented)* · `CONF` = `policy_conflict`

## 1. Five-Zone Matrix

| Dimension | Zone 1: Out-of-Band Approval & MFA | Zone 2: Operator Workstation | Zone 3: Managed Bastion / Admin Workspace | Zone 4: Control-Plane Runtime *(MFT · Object Storage · IAM)* | Zone 5: Isolated Synthetic Lab *(Loopback / CI)* |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **1. Identity** | `COND` *(human approver only)* | `UNK` | `UNK` | `UNK` *(verify non-human service identity rules)* | `EP` *(local synthetic identity)* |
| **2. Interface** | `PROH` *(no automated MFA execution)* | `UNK` | `UNK` | `UNK` *(prefer `native_api`)* | `EP` *(`native_api` on `127.0.0.1`)* |
| **3. Data Classification** | `UNK` *(ticket IDs/approvals only)* | `UNK` | `UNK` *(metadata only)* | `UNK` *(control-plane metadata vs. `PROH` payloads)* | `EP` *(`synthetic` only)* |
| **4. Destination** | `UNK` *(identity provider endpoints)* | `UNK` | `UNK` *(allowlisted internal endpoints)* | `UNK` *(allowlisted `https://` control-plane URIs)* | `COND` *(`127.0.0.1` loopback only)* |
| **5. Operation** | `COND` *(human approve/deny only)* | `UNK` | `UNK` | `UNK` *(split `read` observability vs. `APPR` mutations)* | `EP` *(synthetic `T1`–`T6` suite)* |
| **6. Environment** | `UNK` | `UNK` | `UNK` *(verify non-prod workspace)* | `UNK` *(verify non-prod MFT/storage targets)* | `COND` *(`synthetic_lab` only)* |
| **7. Autonomy** | `COND` *(human-only)* | `UNK` | `UNK` | `UNK` *(define credential/queue kill switch)* | `EP` *(local kill-switch file tested)* |
| **8. Audit Requirements** | `UNK` *(IdP / MFA audit log)* | `UNK` *(endpoint audit log)* | `UNK` *(session & network logs)* | `UNK` *(MFT + IAM + cloud audit trail)* | `EP` *(hash-chained ledger + receipt)* |

## 2. Per-Zone Policy Evidence Template

```yaml
worksheet_id: "ZONES-DISCOVERY-TEMPLATE"
status: "DRAFT_DOCUMENTATION_ONLY"
review_date_utc: "YYYY-MM-DD"

role_separation:
  requester_zone: "Zone 2 (Operator Workstation) or Zone 3 (Managed Bastion)"
  approver_zone: "Zone 1 (Out-of-Band MFA + Change Ticket) — distinct human approver"
  executor_zone: "Zone 4 (Control-Plane Runtime — least-privilege service identity)"
  independent_verifier: "<distinct audit review principal>"

zones:
  zone_1_out_of_band_mfa:
    policy_doc_ref: "<IAM / MFA Standard>"
    policy_owner: "<Identity & Access Management>"
    notes: "Human out-of-band approval and MFA verification only; never automated."
  zone_2_operator_workstation:
    policy_doc_ref: "<Workstation / Developer Tooling Standard>"
    policy_owner: "<Endpoint Engineering>"
    notes: "Confirm permitted local authoring, CLI validation, and request submission rules."
  zone_3_managed_bastion:
    policy_doc_ref: "<Bastion / Privileged Workspace Policy>"
    policy_owner: "<Platform / Cloud Engineering>"
    notes: "Confirm network egress allowlists and non-production workspace availability."
  zone_4_control_plane_runtime:
    policy_doc_ref: "<MFT / Object Storage / IAM Integration Standard>"
    policy_owner: "<Platform Security>"
    notes: "Confirm short-lived secret brokering, read-only API role, metadata-only permissions, and mandatory audit sink."
  zone_5_isolated_synthetic_lab:
    policy_doc_ref: "docs/allowance_matrix_template.md"
    policy_owner: "<Maintainer>"
    notes: "Synthetic fixtures and 127.0.0.1 loopback harness only."
```
