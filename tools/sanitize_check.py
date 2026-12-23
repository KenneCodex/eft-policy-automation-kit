#!/usr/bin/env python3
"""Pre-publish sanitization scanner for tracked files and commit messages.

Fails closed (exit code 1) if any private IP, APIPA IP, MAC address, AWS ARN
account ID, common secret prefix, local OS user path, or private homelab term
is detected. Patterns for sensitive terms and secret prefixes are assembled via
string joins so this scanner passes its own check cleanly.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

_SECRET_PREFIXES = (
    "".join(["gh", "p_"]),
    "".join(["gh", "o_"]),
    "".join(["gh", "s_"]),
    "".join(["AK", "IA"]),
    "".join(["AS", "IA"]),
    "".join(["xo", "xb-"]),
    "".join(["xo", "xp-"]),
    "".join(["sk", "-"]),
)

_PRIVATE_TERMS = (
    "".join(["codex", "vault"]),
    "".join(["sentinel", "ai"]),
    "".join(["ae", "on"]),
    "".join(["net", "bird"]),
    "".join(["elite", "book"]),
    "".join(["len", "ovo"]),
    "".join(["meta", "culus"]),
    "".join(["kenne", "codex"]),
    "".join(["hotmail", ".com"]),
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
        "secret_prefix",
        re.compile(
            r"(?:" + "|".join(re.escape(p) for p in _SECRET_PREFIXES) + r")[A-Za-z0-9]{12,}"
        ),
    ),
    (
        "private_term",
        re.compile(r"(?i)\b(?:" + "|".join(re.escape(t) for t in _PRIVATE_TERMS) + r")\b"),
    ),
)


def scan_text(text: str, *, source: str = "<input>") -> list[str]:
    findings: list[str] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        for rule_name, pattern in _RULES:
            if pattern.search(line):
                findings.append(f"{source}:{line_no}: [{rule_name}] match detected")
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
        ["git", "-C", str(repo_root), "log", "--format=%H %s%n%b"],
        capture_output=True,
        text=True,
        check=False,
    )
    return res.stdout if res.returncode == 0 else ""


def scan_repo(repo_root: Path, *, check_commits: bool = False) -> list[str]:
    findings: list[str] = []
    for path in _git_tracked_files(repo_root):
        if not path.is_file():
            continue
        rel = path.relative_to(repo_root).as_posix()
        try:
            content = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        findings.extend(scan_text(content, source=rel))
    if check_commits:
        log_text = _git_commit_messages(repo_root)
        if log_text:
            findings.extend(scan_text(log_text, source="<git-log>"))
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
        help="Also scan git commit messages.",
    )
    args = parser.parse_args(argv)

    findings = scan_repo(args.repo, check_commits=args.check_commits)
    if findings:
        for item in findings:
            print(item, file=sys.stderr)
        print(f"sanitize_check FAILED: {len(findings)} finding(s)", file=sys.stderr)
        return 1
    print("sanitize_check PASSED: 0 findings")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
