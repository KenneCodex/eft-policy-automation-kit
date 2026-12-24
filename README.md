# eft-policy-automation-kit

A generic, employer-agnostic, **policy-first fail-closed governance kit** for evaluating Managed File Transfer (MFT / EFT) APIs, cloud object storage metadata (e.g., S3), virtual desktop workspaces (VDI), and Privileged Access Management (PAM) boundaries before enabling any automation.

Zero runtime dependencies (Python 3.10+ standard library only). All built-in tests run strictly against an ephemeral `127.0.0.1` loopback mock server using synthetic fixtures only.

## Core Invariants

1. **Documentation-only discovery first.** Map written policies across all eight envelope dimensions before touching any live interface.
2. **Technical availability is never authorization.** Open ports, installed SDKs, or reachable endpoints do not grant permission.
3. **Ambiguity fails closed.** Missing, undocumented (`unknown`), or conflicting (`policy_conflict`) classifications deny execution.
4. **Control plane vs. data plane split.** Read-only observability (job/rule status, certificate expiry, storage metadata, audit logs) is separated from `prohibited` raw file payload ingestion.
5. **Role separation.** Separate `requester`, `approver`, `executor`, and `independent_verifier`. Self-approval is rejected, and out-of-band MFA authenticator devices are never automated.
6. **Interface preference hierarchy.**
   - Tier 1: Approved MCP servers and native vendor APIs (`approved_mcp_or_native_api`)
   - Tier 2: Deterministic workflow orchestration (`deterministic_orchestration`)
   - Tier 3: Structured UI automation (`structured_ui`)
   - Tier 4: Simulated KVM (`deferred_kvm`) — deferred fallback only, never a control bypass.

## One-Way Intake Model

This repository is intended strictly as a **one-way generic upstream library**:

```text
[Generic Upstream Repo]  --one-way, pinned by commit SHA-->  [Private Internal Repo / Authorized VPC]
 (templates, schemas, synthetic tests only)                   (internal policy refs, real configs)
```

Never push internal policy excerpts, hostnames, bucket names, account IDs, logs, or work-derived artifacts back into a public upstream repository.

When importing into an authorized internal workspace, pin by exact release tag/commit SHA and immediately detach the upstream remote so an accidental `git push` cannot leak internal edits:

```bash
git clone --branch v0.2.0 --depth 1 <upstream-https-url>
cd eft-policy-automation-kit
git remote remove origin
```

## Repository Layout

- `docs/allowance_matrix_template.md` — Reusable 8-dimension × 6-class × 4-tier template and YAML header.
- `docs/trust_zone_discovery_worksheet.md` — Blank 5-zone × 8-dimension policy discovery worksheet (Mobile/MFA, Managed Laptop, VDI, PAM/MFT/Cloud, Isolated Lab).
- `docs/mft_cloud_control_plane_pattern.md` — Reference pattern separating MFT/EFT + S3 control-plane observability, approval-gated mutations, and prohibited data-plane payloads.
- `docs/ai_assistant_boundaries.md` — Guardrails for AI coding assistants reading this repo one-way.
- `examples/` — Schema-validated example envelopes (`eft_readonly_control_plane.envelope.json`, `eft_mutation_approval_gated.envelope.json`) and a worked synthetic zone worksheet (`zone_discovery_filled_synthetic.yaml`).
- `schemas/allowance_envelope.schema.json` — JSON Schema (Draft 2020-12) for envelope validation.
- `src/allowance_evaluator.py` — Stdlib-only fail-closed evaluator, `validate-envelope` CLI, tamper-evident hash-chained ledger, emergency kill switch, untrusted-evidence wrapper, and `127.0.0.1` synthetic MFT/EFT mock target (`T1`–`T6`).
- `tests/test_allowance_evaluator.py` — Deterministic unit, schema, and integration tests.
- `tools/sanitize_check.py` — Pre-publish leak scanner covering tracked files, commit messages/emails, and optional external `--blocklist-file` / `SANITIZE_EXTRA_TERMS`.

## Quickstart

```bash
ruff check .
pytest -q
python tools/sanitize_check.py --check-commits
python -m src.allowance_evaluator validate-envelope examples/eft_readonly_control_plane.envelope.json --json
python -m src.allowance_evaluator --json
```

To check against private/org-specific terms stored strictly outside the repo:

```bash
python tools/sanitize_check.py --check-commits --blocklist-file /path/to/local-blocklist.txt
```

## License

MIT — see [LICENSE](LICENSE).
