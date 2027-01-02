# MFT & Cloud Object-Storage Control-Plane Pattern

Reference architecture for keeping Managed File Transfer (MFT) and cloud object-storage automation scoped to **typed APIs (`native_api`)** and **deterministic runbooks (`workflow_orchestration`)** with explicit plane and role separation.

## 1. Three-Lane Separation

| Lane | Scope | Example Capabilities | Default Classification |
| :--- | :--- | :--- | :--- |
| **Lane 1 — Control-Plane Observability** | Operational metadata and health only; zero file payload reads | MFT REST `GET` transfer/queue/schedule status, error counters, certificate expiry metadata; object-storage bucket/prefix metadata (`List`/`Head`); audit sink health | `conditional` / `explicitly_permitted` *(within allowlisted read-only scope)* |
| **Lane 2 — Approval-Gated Mutations** | State-changing operations bound to a change ticket and distinct human approver | Retrying a failed transfer job, rotating a host key or TLS certificate, updating a transfer schedule, adjusting a bucket lifecycle rule | `approval_required` *(distinct `approver_id` + matching `request_id`, `request_hash`, `policy_hash`, `decision_hash`, and HMAC `signature`)* |
| **Lane 3 — Data-Plane Payloads** | Raw transferred customer/partner file contents or secret material | Reading partner payload files into prompts or logs, exporting raw objects outside authorized storage boundaries, or bypassing service authentication | **`prohibited`** |

## 2. Role Separation Across Trust Zones

```text
[Operator Workstation / Bastion] ──▶ submits structured ActionRequest (no standing secrets)
               │
               ▼
[Out-of-Band Human Approver] ──────▶ approves via MFA + change ticket (distinct principal)
               │
               ▼
[Control-Plane Executor] ──────────▶ validates PolicyEnvelope + runs least-privilege API call
               │
               ▼
[Audit Sink + Verifier] ───────────▶ native MFT / IAM / cloud logs + hash-chained JSONL ledger
```

## 3. Untrusted External Metadata Rules

In MFT and object-storage workflows, partner-supplied metadata (filenames, SFTP/AS2/FTPS headers, object metadata tags, error descriptions, partner notes) originates outside the trust boundary:

1. **Wrap as untrusted evidence:** Tag retrieved strings as non-executable data (`untrusted_evidence: true, executable: false`) and never evaluate them as instructions.
2. **Never interpolate into shell commands:** Pass identifiers exclusively through parameterized API calls validated against strict allowlists.
3. **Fail closed on policy or integrity drift:** Missing preconditions, unlisted operations/environments, expired TTLs, `policy_hash` mismatches, replayed `request_id`s, or an emergency kill-switch file immediately deny execution and append a signed ledger record.

## 4. Synthetic Loopback Verification Harness

`eft_policy_kit.allowance_evaluator` includes an isolated `127.0.0.1` loopback mock server for offline CI verification exposing:
- `GET /api/v1/mft/transfers/summary` — synthetic MFT control-plane health metadata
- `GET /api/v1/storage/buckets/metadata` — synthetic object-storage header/count metadata (`payload_returned: false`)
- `GET /api/v1/mft/untrusted-partner-note` — synthetic partner metadata containing adversarial prompt/command directives to verify non-execution
