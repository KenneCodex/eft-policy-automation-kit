# Five-Zone × Eight-Dimension Trust-Zone Discovery Worksheet

> **Purpose:** Blank, documentation-only discovery worksheet for evaluating automation permissions separately per device/workspace trust zone. Fill in real policy references **only** inside your private internal repository — never push filled worksheets back to a public upstream repo.

**Legend (Fail-Closed):**
`EP` = `explicitly_permitted` · `COND` = `conditional` · `APPR` = `approval_required` · `PROH` = `prohibited` · `UNK` = `unknown` *(default until documented)* · `CONF` = `policy_conflict`

## 1. Five-Zone Matrix

| Dimension | Zone 1: Mobile Device *(MDM + Out-of-Band MFA)* | Zone 2: Managed Endpoint *(Corporate Laptop)* | Zone 3: Virtual Desktop *(Managed VDI / VPC)* | Zone 4: PAM / Privileged Server & Cloud Control Plane *(MFT/EFT · S3 · IAM)* | Zone 5: Isolated Synthetic Lab *(Loopback / Air-Gapped VM)* |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **1. Identity** | `COND` *(human MFA/approver only)* | `UNK` | `UNK` | `UNK` *(verify PAM/IAM non-human identity rules)* | `EP` *(local synthetic identity)* |
| **2. Interface** | `PROH` *(no executor / no MFA automation)* | `UNK` *(Tier 4 KVM = `PROH`)* | `UNK` *(external OCR/KVM = `PROH`)* | `UNK` *(prefer Tier 1 REST/IAM/PAM API)* | `EP` *(Tier 1 local `127.0.0.1` mock)* |
| **3. Data Classification** | `UNK` *(ticket IDs/prompts only)* | `UNK` | `UNK` *(no outbound copy/export)* | `UNK` *(split control-plane metadata vs. `PROH` payloads)* | `EP` *(synthetic only; corp data = `PROH`)* |
| **4. Destination** | `UNK` *(sanctioned MDM apps only)* | `UNK` *(personal PC bridge = `PROH`)* | `UNK` *(in-VPC endpoints only)* | `UNK` *(allowlisted VPC/API/bucket endpoints)* | `COND` *(`127.0.0.1` loopback only)* |
| **5. Operation** | `COND` *(human approve/deny only)* | `UNK` | `UNK` | `UNK` *(separate `GET` metadata vs. `APPR` mutations)* | `EP` *(synthetic `T1`–`T6` eval)* |
| **6. Environment** | `UNK` | `UNK` | `UNK` *(check non-prod VDI availability)* | `UNK` *(verify non-prod MFT/bucket availability)* | `COND` *(`personal_isolated_lab` only)* |
| **7. Autonomy** | `COND` *(human-only)* | `UNK` | `UNK` | `UNK` *(define token/IAM revoke kill switch)* | `EP` *(local kill switch tested)* |
| **8. Audit Requirements** | `UNK` *(IdP/MFA audit log)* | `UNK` *(EDR / endpoint logs)* | `UNK` *(VDI / VPC flow logs)* | `UNK` *(PAM + MFT + cloud audit trail)* | `EP` *(hash-chained ledger + receipt)* |

## 2. Per-Zone Policy Evidence Template (Fill Internally Only)

```yaml
worksheet_id: "ZONES-DISCOVERY-TEMPLATE"
status: "DRAFT_DOCUMENTATION_ONLY"
review_date_utc: "YYYY-MM-DD"

role_separation:
  requester_zone: "Zone 2 (Managed Endpoint) or Zone 3 (VDI)"
  approver_zone: "Zone 1 (Out-of-Band MFA + Approval App) — distinct human approver"
  executor_zone: "Zone 4 (Authorized VPC / MFT API / Cloud IAM — only if approved)"
  independent_verifier: "<distinct principal / audit review role>"

zones:
  zone_1_mobile_authenticator:
    policy_doc_ref: "<MDM / MFA Policy>"
    policy_owner: "<Security / IAM>"
    notes: "Never automate MFA approvals or run executors on the authenticator device."
  zone_2_managed_endpoint:
    policy_doc_ref: "<Endpoint Security / Acceptable Use Policy>"
    policy_owner: "<IT / Endpoint Security>"
    notes: "Confirm sanctioned local tools vs. VDI-only access."
  zone_3_virtual_desktop:
    policy_doc_ref: "<VDI / DLP Policy>"
    policy_owner: "<Cloud / VDI Team>"
    notes: "Confirm approved in-VPC tooling and non-prod workspace availability."
  zone_4_pam_mft_cloud:
    policy_doc_ref: "<PAM / MFT / Cloud IAM Integration Standard>"
    policy_owner: "<PAM / MFT / Cloud Security>"
    notes: "Confirm non-human secret brokering, read-only API role, metadata-only IAM, and mandatory audit sink."
  zone_5_isolated_synthetic_lab:
    policy_doc_ref: "docs/allowance_matrix_template.md"
    policy_owner: "<Lab Owner>"
    notes: "Synthetic fixtures and 127.0.0.1 loopback or isolated lab target only."
```

## 3. One-Way Upstream Intake Check

| Dimension | Generic Public Repo Intake Pattern | Default Status |
| :--- | :--- | :---: |
| **Interface** | Read-only HTTPS Git import / internal mirror, pinned by exact commit SHA | `UNK` *(verify OSS intake policy)* |
| **Data Classification** | Public / synthetic only (must pass `tools/sanitize_check.py`) | `COND` *(strictly one-way outbound-free)* |
| **Operation** | Read-only import; **zero** push-back of internal data | `APPR` *(OSS intake + IP clearance)* |
