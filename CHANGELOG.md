# Changelog

All notable changes to `eft-policy-automation-kit` are documented in this file.

## [0.5.0] - 2027-01-01

### Added
- `schemas/action_request.schema.json` (Draft 2020-12) and `validate_request_file()`, enforced automatically in `evaluate-request`.
- Optional per-envelope `allowed_executors` and `allowed_approvers` principal allowlists (with non-overlap validation).
- Safe key input flags on `eft-policy-kit sign-approval`: `--approver-keys`, `--key-file`, and `--key-env` (avoiding secret exposure in process arguments).
- `--staged` Git index scanning mode on `tools/sanitize_check.py`, plus detection for IPv6 ULA/link-local addresses (`fc00::/7`, `fe80::/10`), Azure `AccountKey`/`SharedAccessSignature` secrets, JWT bearer tokens, and `pypi-`/`npm_`/`hf_` tokens.
- PEP 561 `py.typed` marker, `SECURITY.md`, `CHANGELOG.md`, PyPI classifiers/URLs, and an Ubuntu + Windows × Python 3.10 + 3.12 GitHub Actions CI matrix.

### Fixed
- Restricted destination URLs strictly to clean `http://` or `https://` URIs without userinfo or fragments (closing `file://localhost/...` and non-HTTP scheme acceptance).
- Replaced `str(...)` coercion in `ActionRequest.from_dict()` with strict `isinstance(..., str)` validation so `null` or numeric JSON fields never coerce to `"None"`.
- Required explicit timezone offsets (`Z` or `±HH:MM`) on all ISO-8601 timestamps and calendar validation (`date.fromisoformat`) on `review_date_utc`.
- Committed `request_id` into in-memory `seen_request_ids` only after durable ledger `fsync` succeeds.

## [0.4.0] - 2027-01-01

### Added
- HMAC-SHA256 request-bound approval signing and verification (`compute_request_hash`, `sign_decision`, `approver_keys`, `eft-policy-kit sign-approval`).
- Case-insensitive ASCII principal validation (`_canonical_principal`) blocking whitespace and homoglyph spoofing.
- Deeply immutable `PolicyEnvelope` containers (`MappingProxyType`), literal `True` precondition checks, fail-closed `jsonschema` loading, and crash-safe durable ledgers with `<ledger>.head.json` truncation anchors and `<ledger>.freeze.json` emergency-stop persistence.
- Multi-encoding (`UTF-8`, `UTF-16`, `UTF-32`, `Latin-1`) and full reachable Git object history scanning (`--check-commits`) in `tools/sanitize_check.py`.

## [0.3.0] - 2027-01-01

### Added
- Standard `src/eft_policy_kit/` package layout and `eft-policy-kit` CLI (`validate-envelope`, `evaluate-request`, `verify-ledger`, `run-suite`).
- Explicit envelope allowlists (`allowed_operations`, `allowed_environments`, `allowed_interface_tiers`, `allowed_data_classifications`), full-envelope `policy_hash`, and `APPROVED_INTERNAL` `https://` transport validation.

## [0.2.0] - 2026-12-24

### Added
- JSON Schema CI validation, worked example envelopes, and expanded sanitizer checks.

## [0.1.0] - 2026-12-23

### Added
- Initial 8-dimension fail-closed policy evaluator, `127.0.0.1` loopback test harness (`T1`–`T6`), and pre-publish sanitizer.
