#!/usr/bin/env python3
"""Pre-publish sanitization scanner for tracked files and commit metadata.

Fails closed (exit code 1) if any generic sensitive pattern is detected:
  - RFC1918 private IPs (10/8, 172.16/12, 192.168/16) and APIPA (169.254/16)
  - MAC addresses and AWS 12-digit account ARNs
  - PEM private key headers, common API/PAT token prefixes, Slack webhooks,
    and URL-embedded credentials
  - Local OS user paths and personal consumer email addresses
  - Optional org/project-specific terms supplied outside the repo via
    --blocklist-file or the SANITIZE_EXTRA_TERMS environment variable
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path

_SECRET_PREFIXES = (
    "".join(["github", "_pat_"]),
    "".join(["gh", "p_"]),
    "".join(["gh", "o_"]),
    "".join(["gh", "s_"]),
    "".join(["gh", "u_"]),
    "".join(["gh", "r_"]),
    "".join(["gl", "pat-"]),
    "".join(["AK", "IA"]),
    "".join(["AS", "IA"]),
    "".join(["AI", "za"]),
    "".join(["xo", "xb-"]),
    "".join(["xo", "xp-"]),
    "".join(["xo", "xa-"]),
    "".join(["xo", "xr-"]),
    "".join(["sk", "-"]),
)

_PEM_HEADER = "".join(["-----", "BEGIN "]) + r"[A-Z0-9 ]*" + "".join(["PRIVATE", " KEY-----"])

_SLACK_WEBHOOK = (
    r"https://hooks\.slack\.com/services/T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/[A-Za-z0-9]{16,}"
)

_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "rfc1918_10",
        re.compile(r"\b10\.(?:\d{1,3}\.){2}\d{1,3}\b"),
    ),
    (
        "rfc1918_172",
        re.compile(r"\b172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}\b"),
    ),
    (
        "rfc1918_192_168",
        re.compile(r"\b192\.168\.\d{1,3}\.\d{1,3}\b"),
    ),
    (
        "apipa_169_254",
        re.compile(r"\b169\.254\.\d{1,3}\.\d{1,3}\b"),
    ),
    (
        "mac_address",
        re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b"),
    ),
    (
        "aws_arn_account_id",
        re.compile(r"arn:aws[a-z-]*:[a-z0-9-]*:[a-z0-9-]*:\d{12}:"),
    ),
    (
        "local_user_path",
        re.compile(r"(?i)(?:C:\\Users\\|/Users/|/home/)[A-Za-z0-9._-]+"),
    ),
    (
        "pem_private_key",
        re.compile(_PEM_HEADER),
    ),
    (
        "personal_email",
        re.compile(
            r"(?i)\b[A-Za-z0-9._%+-]+@(?:gmail|hotmail|outlook|yahoo|icloud|protonmail)\.com\b"
        ),
    ),
    (
        "secret_prefix",
        re.compile(
            r"(?:" + "|".join(re.escape(p) for p in _SECRET_PREFIXES) + r")[A-Za-z0-9_-]{12,}"
        ),
    ),
    (
        "slack_webhook",
        re.compile(_SLACK_WEBHOOK),
    ),
    (
        "url_embedded_credentials",
        re.compile(r"https?://[^\s:@/<>\"']+:[^\s@/<>\"']+@[A-Za-z0-9.-]+"),
    ),
)


def load_extra_terms(blocklist_file: Path | None = None) -> tuple[str, ...]:
    """Load optional caller-supplied blocklist terms from file and env var."""
    terms: list[str] = []
    if blocklist_file is not None:
        if not blocklist_file.is_file():
            raise FileNotFoundError(f"Blocklist file not found: {blocklist_file}")
        for raw_line in blocklist_file.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if line and not line.startswith("#"):
                terms.append(line)
    env_raw = os.environ.get("SANITIZE_EXTRA_TERMS", "")
    if env_raw:
        for item in env_raw.split(","):
            cleaned = item.strip()
            if cleaned:
                terms.append(cleaned)
    return tuple(dict.fromkeys(terms))


def _compile_extra_rule(extra_terms: Sequence[str]) -> re.Pattern[str] | None:
    cleaned = [t.strip() for t in extra_terms if t.strip()]
    if not cleaned:
        return None
    return re.compile(r"(?i)\b(?:" + "|".join(re.escape(t) for t in cleaned) + r")\b")


def scan_text(
    text: str,
    *,
    source: str = "<input>",
    extra_terms: Sequence[str] = (),
) -> list[str]:
    findings: list[str] = []
    extra_rule = _compile_extra_rule(extra_terms)
    for line_no, line in enumerate(text.splitlines(), start=1):
        for rule_name, pattern in _RULES:
            if pattern.search(line):
                findings.append(f"{source}:{line_no}: [{rule_name}] match detected")
        if extra_rule is not None and extra_rule.search(line):
            findings.append(f"{source}:{line_no}: [extra_blocklist_term] match detected")
    return findings


def _git_tracked_files(repo_root: Path) -> list[Path]:
    res = subprocess.run(
        ["git", "-C", str(repo_root), "ls-files", "-z"],
        capture_output=True,
        check=True,
    )
    out = res.stdout.decode("utf-8", errors="replace")
    return [repo_root / p for p in out.split("\0") if p]


def _git_commit_messages(repo_root: Path) -> str:
    res = subprocess.run(
        ["git", "-C", str(repo_root), "log", "--format=%H %ae %ce %s%n%b"],
        capture_output=True,
        text=True,
        check=False,
    )
    return res.stdout if res.returncode == 0 else ""


def scan_repo(
    repo_root: Path,
    *,
    check_commits: bool = False,
    extra_terms: Sequence[str] = (),
) -> list[str]:
    findings: list[str] = []
    for path in _git_tracked_files(repo_root):
        if not path.is_file():
            continue
        rel = path.relative_to(repo_root).as_posix()
        try:
            content = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        findings.extend(scan_text(content, source=rel, extra_terms=extra_terms))
    if check_commits:
        log_text = _git_commit_messages(repo_root)
        if log_text:
            findings.extend(scan_text(log_text, source="<git-log>", extra_terms=extra_terms))
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Fail-closed pre-publish sanitization scanner.")
    parser.add_argument(
        "--repo",
        type=Path,
        default=Path(__file__).resolve().parents[1],
        help="Repository root to scan.",
    )
    parser.add_argument(
        "--check-commits",
        action="store_true",
        help="Also scan git commit messages, author emails, and committer emails.",
    )
    parser.add_argument(
        "--blocklist-file",
        type=Path,
        default=None,
        help="Optional untracked file containing extra private/org terms (one per line).",
    )
    args = parser.parse_args(argv)

    extra_terms = load_extra_terms(args.blocklist_file)
    findings = scan_repo(args.repo, check_commits=args.check_commits, extra_terms=extra_terms)
    if findings:
        for item in findings:
            print(item, file=sys.stderr)
        print(f"sanitize_check FAILED: {len(findings)} finding(s)", file=sys.stderr)
        return 1
    print("sanitize_check PASSED: 0 findings")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
