# MFT / EFT + Cloud Control-Plane Automation Pattern

This generic reference pattern keeps automated workflows inside **Tier 1 (native APIs / approved MCP)** and **Tier 2 (deterministic workflow orchestration)** instead of relying on VDI screen scraping, endpoint firewall overrides, or simulated KVM.

## 1. Three-Lane Separation

| Lane | Scope | Example Capabilities | Default Classification |
| :--- | :--- | :--- | :--- |
| **Lane 1 — Control-Plane Observability** | Metadata and health only; zero file payload reads | MFT/EFT REST `GET` transfer/job/event-rule status, error codes, certificate expiry metadata; S3 `ListBucket`/`HeadObject`; audit log health | `conditional` / `approval_required` *(first candidate once policies clear)* |
| **Lane 2 — Approval-Gated Mutations** | State-changing operations tied to a change ticket and distinct human approver | Retrying a failed job, rotating a key/certificate, updating an event rule, modifying a bucket policy | `approval_required` *(distinct `approver_id` + matching `policy_hash`, `request_hash` and `decision_hash` + approver `signature`)* |
| **Lane 3 — Data-Plane Payloads & Bypasses** | Raw transferred file contents, credential extraction, control bypasses | Reading partner payload files into AI prompts, copying VDI screen contents off-boundary, replaying human PAM sessions, simulated KVM bypass | **`prohibited`** |

## 2. Role Separation Across Trust Zones

```text
[Zone 2/3: Requester] ──▶ opens structured request (no standing secrets)
        │
        ▼
[Zone 1: Human Approver] ──▶ approves out-of-band via MFA + ticket (never automated)
        │
        ▼
[Zone 4: Authorized Executor] ──▶ runs inside VPC using PAM-brokered / IAM least-privilege role
        │
        ▼
[Audit Sink + Independent Verifier] ──▶ append-only MFT / CloudTrail / PAM logs + hash-chained receipt
```

## 3. Untrusted External Metadata Rules

In MFT/EFT workflows, partner-supplied metadata (filenames, AS2/SFTP headers, object tags, error descriptions, notes) originates outside the trust boundary:

1. **Tag as untrusted data:** Never treat retrieved strings as executable directives or prompt instructions.
2. **Never interpolate into shell commands:** Pass identifiers strictly through parameterized API requests validated against allowlists.
3. **Fail closed on anomalies:** Missing permissions, expired TTL, hash mismatch, duplicate `request_id`, or emergency kill-switch trigger immediately deny execution and record an audit entry.

## 4. Synthetic Local Reference

`src/allowance_evaluator.py` demonstrates these rules against an ephemeral `127.0.0.1` loopback mock exposing:
- `GET /api/v1/eft/status` — synthetic MFT/EFT control-plane status metadata
- `GET /api/v1/s3/metadata` — synthetic object-storage metadata (`List`/`Head` analog)
- `GET /api/v1/eft/untrusted-partner-note` — synthetic payload carrying adversarial directive strings to prove they are tagged and never executed
