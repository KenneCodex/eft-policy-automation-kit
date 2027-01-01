#!/usr/bin/env python3
"""Pre-publish sanitization scanner for tracked files and git history.

Fails closed (exit code 1) if any generic sensitive pattern is detected:
  - RFC1918 private IPs (10/8, 172.16/12, 192.168/16) and APIPA (169.254/16)
  - MAC addresses and AWS 12-digit account ARNs
  - PEM private key headers and common API token prefixes
  - Local OS user paths and personal consumer email addresses
  - Optional org/project-specific terms supplied outside the repo via
    --blocklist-file or the SANITIZE_EXTRA_TERMS environment variable

With --check-commits it also scans every commit, tag and file version reachable from any
ref, so content that was committed and later deleted is still reported.
"""

from __future__ import annotations

import argparse
import codecs
import os
import re
import subprocess
import sys
from collections.abc import Iterator, Sequence
from pathlib import Path

# Split so that this file does not match its own rules.
_SECRET_PATTERN = (
    r"(?<![A-Za-z0-9])(?:"
    + "|".join(
        (
            "".join(["gh", "[opsur]_"]) + r"[A-Za-z0-9]{12,}",
            "".join(["github", "_pat_"]) + r"[A-Za-z0-9_]{12,}",
            "".join(["A[KS]", "IA"]) + r"[A-Z0-9]{12,}",
            "".join(["xo", "x[abeoprs]-"]) + r"[A-Za-z0-9-]{12,}",
            "".join(["sk", "-"]) + r"(?:(?:proj|svcacct|admin|ant)-[A-Za-z0-9_-]{12,}"
            r"|[A-Za-z0-9]{12,})",
            "".join(["AI", "za"]) + r"[A-Za-z0-9_-]{16,}",
        )
    )
    + ")"
)

_PEM_HEADER = "".join(["-----", "BEGIN "]) + r"[A-Z0-9 ]*" + "".join(["PRIVATE", " KEY-----"])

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
        re.compile(r"(?i)(?:[A-Z]:\\+Users\\+|/Users/|/home/)[A-Za-z0-9._-]+"),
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
        re.compile(_SECRET_PATTERN),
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
    # Deduplicate while preserving order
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


def decode_bytes(data: bytes) -> str:
    """Decode any file to scannable text, so no encoding can hide a match."""
    if data.startswith((codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE)):
        return data.decode("utf-32", errors="replace")
    if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return data.decode("utf-16", errors="replace")
    # Mostly-ASCII UTF-16 without a BOM has a NUL in nearly every other byte.
    nul_even, nul_odd = data[::2].count(0), data[1::2].count(0)
    if max(nul_even, nul_odd) * 4 > len(data):
        encoding = "utf-16-le" if nul_odd > nul_even else "utf-16-be"
        return data.decode(encoding, errors="replace")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")


def _git(repo_root: Path, *args: str, stdin: bytes | None = None) -> bytes:
    """Run git and raise if it fails, so a git error can never look like a clean scan."""
    return subprocess.run(
        ["git", "-C", str(repo_root), *args], input=stdin, capture_output=True, check=True
    ).stdout


def _git_tracked_files(repo_root: Path) -> list[Path]:
    out = _git(repo_root, "ls-files", "-z").decode("utf-8", errors="replace")
    return [repo_root / p for p in out.split("\0") if p]


def _git_history(repo_root: Path) -> Iterator[tuple[str, str]]:
    """Yield (source, text) for every commit, tag and blob reachable from any ref."""
    if _git(repo_root, "rev-parse", "--is-shallow-repository").strip() == b"true":
        print("warning: shallow clone, older history was not scanned", file=sys.stderr)
    listing = _git(repo_root, "rev-list", "--objects", "--all").splitlines()
    if not listing:
        return
    names = [line.partition(b" ") for line in listing]
    request = b"".join(oid + b"\n" for oid, _, _ in names)
    stream = _git(repo_root, "cat-file", "--batch", stdin=request)
    pos = 0
    for oid, _, name in names:
        header_end = stream.index(b"\n", pos)
        _, kind, size = stream[pos:header_end].split(b" ")
        start = header_end + 1
        end = start + int(size)
        pos = end + 1
        if kind == b"tree":
            continue
        label = name.decode("utf-8", errors="replace") if kind == b"blob" else kind.decode()
        yield f"<history {oid[:10].decode()}> {label}", decode_bytes(stream[start:end])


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
        content = decode_bytes(path.read_bytes())
        findings.extend(scan_text(content, source=rel, extra_terms=extra_terms))
    if check_commits:
        for source, text in _git_history(repo_root):
            findings.extend(scan_text(text, source=source, extra_terms=extra_terms))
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
        help="Also scan all commits, tags and past file versions reachable from any ref.",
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
