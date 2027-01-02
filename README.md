# eft-policy-automation-kit

A zero-dependency, **policy-first fail-closed authorization framework** for governing automation against Managed File Transfer (MFT) gateways and cloud object-storage control planes.

Built on Python 3.10+ standard library only. Separates read-only control-plane observability from HMAC-signed approval-gated mutations and prohibited data-plane payload access, producing crash-safe hash-chained JSONL audit ledgers and self-hashed verification receipts.

## Core Invariants

1. **Immutable policy envelope before execution.** Every automated request must bind by SHA-256 `policy_hash` (covering every envelope field) to a validated, deeply read-only 8-dimension `PolicyEnvelope`.
2. **Technical reachability is never authorization.** Open ports, installed SDKs, or reachable endpoints do not grant permission to query or mutate state.
3. **Ambiguity fails closed.** Missing, undocumented (`unknown`), or conflicting (`policy_conflict`) classifications deny execution immediately, and `DRAFT_DOCUMENTATION_ONLY` envelopes never authorize execution.
4. **Explicit request-scope allowlists.** An envelope must explicitly allowlist `allowed_operations`, `allowed_environments`, `allowed_interface_tiers`, `allowed_data_classifications`, and `allowed_destinations`. Any unlisted value or empty allowlist fails closed.
5. **Control plane vs. data plane separation.** Control-plane metadata (transfer status, schedule health, certificate expiry, bucket/object headers, audit log status) is strictly isolated from raw transferred file payloads (`data_plane_payload` is hard-denied).
6. **Role separation & request-bound HMAC approvals.** `requester`, `approver`, `executor`, and `independent_verifier` must be distinct, well-formed ASCII principals (checked case-insensitively). Approval records are HMAC-SHA256 signed with the approver's >=32-byte key and bound to one exact `request_hash` and `policy_hash`.
7. **Three-tier interface boundary.**
   - `native_api` — Typed REST/SDK APIs and approved tool connectors with least-privilege scoped credentials.
   - `workflow_orchestration` — Deterministic runbooks, CI/CD jobs, and ticket/queue orchestrators.
   - `approved_ui_connector` — Authorized DOM/accessibility or RPA connectors when no native API exists.

## Operational Guarantees & Trust Model

- **Restart-safe durable state:** Passing `ledger_path` flushes (`fsync`) each decision to disk before returning, maintains a `<ledger>.head.json` truncation anchor, rebuilds consumed `request_id` replay history on startup, and persists emergency stops via `<ledger>.freeze.json`. Damaged or truncated ledgers refuse to load.
- **Schema validation fails closed:** `validate-envelope` requires `jsonschema>=4.0` (included in `.[dev]`); missing or broken schema files fail validation rather than skipping schema checks.
- **Known limits:** The JSONL ledger itself is hash-chained rather than asymmetrically signed—an actor who can rewrite both `<ledger>.jsonl` and `<ledger>.head.json` could forge local history unless `ledger_head_hash` is anchored in an external audit sink. Callers are responsible for authenticating `requester_id` and verifying `preconditions_met` (`True`) before calling `evaluate()`.

## Repository Layout

- `src/eft_policy_kit/` — Installable zero-dependency Python package:
  - `allowance_evaluator.py` — Fail-closed policy evaluator, HMAC-SHA256 approval signer/verifier, durable hash-chained JSONL ledger, emergency kill-switch freeze, untrusted-metadata wrapper, CLI (`validate-envelope`, `sign-approval`, `evaluate-request`, `verify-ledger`, `run-suite`), and `127.0.0.1` synthetic loopback harness (`T1`–`T6`).
- `schemas/allowance_envelope.schema.json` — JSON Schema (Draft 2020-12) defining the canonical allowance envelope contract.
- `examples/` — Hash-bound example envelopes (`eft_readonly_control_plane.envelope.json`, `eft_mutation_approval_gated.envelope.json`), sample action request (`sample_readonly_request.json`), and worked synthetic trust-zone worksheet (`zone_discovery_filled_synthetic.yaml`).
- `docs/` — Policy matrix template, 5-zone discovery worksheet, MFT + object-storage control-plane architecture pattern, and agent/workflow safety boundaries.
- `tools/sanitize_check.py` — Pre-publish sanitization scanner covering tracked files (UTF-8/UTF-16/UTF-32/Latin-1), full reachable Git object history (`--check-commits`), and optional external `--blocklist-file` / `SANITIZE_EXTRA_TERMS`.
- `tests/test_allowance_evaluator.py` — Deterministic unit, schema, cryptographic approval, crash/tamper-detection, multi-encoding sanitizer, CLI, and loopback integration tests.

## Quickstart

```bash
python -m pip install -e ".[dev]"
ruff check .
pytest -q
python tools/sanitize_check.py --check-commits
```

### CLI Usage

Validate an allowance envelope offline against the JSON Schema and fail-closed rules:

```bash
eft-policy-kit validate-envelope examples/eft_readonly_control_plane.envelope.json --json
```

Evaluate a structured action request against an envelope and append to a durable hash-chained JSONL ledger:

```bash
eft-policy-kit evaluate-request \
  --envelope examples/eft_readonly_control_plane.envelope.json \
  --request examples/sample_readonly_request.json \
  --ledger /tmp/allowance_ledger.jsonl \
  --json

eft-policy-kit verify-ledger /tmp/allowance_ledger.jsonl --json
```

Run the built-in `127.0.0.1` synthetic loopback verification suite (`T1`–`T6`):

```bash
eft-policy-kit run-suite --json
```

Run pre-publish sanitization across tracked files and full reachable Git history:

```bash
python tools/sanitize_check.py --check-commits --blocklist-file /path/to/local-blocklist.txt
```

## License

MIT — see [LICENSE](LICENSE).
