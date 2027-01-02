# Security Policy

## Scope & Design Posture

`eft-policy-automation-kit` is an in-process **fail-closed policy evaluation and audit-ledger library** built on the Python 3.10+ standard library.

- **Zero standing network calls:** Only `run-suite` opens an ephemeral `127.0.0.1` loopback socket for synthetic testing. `FailClosedAllowanceEvaluator.evaluate()` performs zero network or shell operations.
- **Caller responsibilities:** Callers must authenticate `requester_id` and `executor_id`, verify objective runtime preconditions (`preconditions_met` boolean `True`), protect approver HMAC keys (`>= 32` random bytes, never accessible to requesters or executors), and anchor `ledger_head_hash` externally when tamper resistance against local root/filesystem rewrite is required.
- **Secret hygiene:** Never pass HMAC keys via `--key-hex` on shared hosts; use `--approver-keys <file>`, `--key-file <file>`, or `--key-env <VAR>`. Run `python tools/sanitize_check.py --staged` as a pre-commit check and `python tools/sanitize_check.py --check-commits` in CI.

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `0.5.x` | Yes |
| `< 0.5.0` | No |

## Reporting a Vulnerability

Please report security issues via [GitHub Security Advisories](https://github.com/KenneCodex/eft-policy-automation-kit/security/advisories/new) rather than opening a public issue containing exploit details. Include a minimal reproduction against synthetic fixtures only (never include real credentials, private hostnames, or sensitive logs).
