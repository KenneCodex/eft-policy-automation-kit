# eft-policy-automation-kit

A zero-dependency, **policy-first fail-closed authorization framework** for governing automation against Managed File Transfer (MFT) gateways and cloud object-storage control planes.

Built on Python 3.10+ standard library only. Separates read-only control-plane observability from approval-gated mutations and prohibited data-plane payload access, producing tamper-evident hash-chained JSONL audit ledgers and self-hashed verification receipts.

## Core Invariants

1. **Policy envelope before execution.** Every automated request must bind by SHA-256 `policy_hash` to a validated 8-dimension allowance envelope.
2. **Technical reachability is never authorization.** Open ports, installed SDKs, or reachable endpoints do not grant permission to query or mutate state.
3. **Ambiguity fails closed.** Missing, undocumented (`unknown`), or conflicting (`policy_conflict`) classifications deny execution immediately.
4. **Explicit request-scope allowlists.** An envelope must explicitly allowlist `allowed_operations`, `allowed_environments`, `allowed_interface_tiers`, `allowed_data_classifications`, and `allowed_destinations`. Any unlisted verb, tier, classification, environment, or URI is denied.
5. **Control plane vs. data plane separation.** Control-plane metadata (transfer status, rule health, certificate expiry, bucket/object headers, audit log status) is strictly isolated from raw transferred file payloads (`data_plane_payload` is hard-denied).
6. **Role separation.** `requester`, `approver`, `executor`, and `independent_verifier` must be distinct principals. Self-approval and executor-approval are rejected, and human out-of-band MFA is never automated.
7. **Three-tier interface boundary.**
   - `native_api` — Typed REST/SDK APIs and approved tool connectors with least-privilege scoped credentials.
   - `workflow_orchestration` — Deterministic runbooks, CI/CD jobs, and ticket/queue orchestrators.
   - `approved_ui_connector` — Authorized DOM/accessibility or RPA connectors when no native API exists.

## Repository Layout

- `src/eft_policy_kit/` — Installable zero-dependency Python package:
  - `allowance_evaluator.py` — Fail-closed policy evaluator, full-envelope SHA-256 `policy_hash` validator, hash-chained JSONL ledger, emergency kill-switch freeze, untrusted-metadata wrapper, CLI (`validate-envelope`, `evaluate-request`, `verify-ledger`, `run-suite`), and `127.0.0.1` synthetic loopback harness (`T1`–`T6`).
- `schemas/allowance_envelope.schema.json` — JSON Schema (Draft 2020-12) defining the canonical allowance envelope contract.
- `examples/` — Hash-bound example envelopes (`eft_readonly_control_plane.envelope.json`, `eft_mutation_approval_gated.envelope.json`), sample action request (`sample_readonly_request.json`), and worked synthetic trust-zone worksheet (`zone_discovery_filled_synthetic.yaml`).
- `docs/`
  - `allowance_matrix_template.md` — Reusable 8-dimension × 6-class policy matrix template.
  - `trust_zone_discovery_worksheet.md` — 5-zone × 8-dimension policy discovery worksheet.
  - `mft_cloud_control_plane_pattern.md` — Reference architecture separating MFT + object-storage control-plane observability, approval-gated mutations, and prohibited data-plane payloads.
  - `ai_assistant_boundaries.md` — Safety boundaries for AI agents and workflow orchestrators operating around MFT/storage control planes.
- `tools/sanitize_check.py` — Pre-publish sanitization scanner for tracked files, commit metadata, and optional external `--blocklist-file` / `SANITIZE_EXTRA_TERMS`.
- `tests/test_allowance_evaluator.py` — Deterministic unit, schema, CLI, tamper-detection, and loopback integration tests.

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
python -m eft_policy_kit validate-envelope examples/eft_readonly_control_plane.envelope.json --json
```

Evaluate a structured action request against an envelope and append to a hash-chained JSONL ledger:

```bash
python -m eft_policy_kit evaluate-request \
  --envelope examples/eft_readonly_control_plane.envelope.json \
  --request examples/sample_readonly_request.json \
  --ledger /tmp/allowance_ledger.jsonl \
  --json

python -m eft_policy_kit verify-ledger /tmp/allowance_ledger.jsonl --json
```

Run the built-in `127.0.0.1` synthetic loopback verification suite (`T1`–`T6`):

```bash
python -m eft_policy_kit run-suite --json
```

Run pre-publish sanitization with an optional external blocklist stored outside the repository:

```bash
python tools/sanitize_check.py --check-commits --blocklist-file /path/to/local-blocklist.txt
```

## License

MIT — see [LICENSE](LICENSE).
