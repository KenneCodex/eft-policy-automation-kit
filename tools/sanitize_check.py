#!/usr/bin/env python3
"""Pre-publish sanitization scanner for tracked files, staged blobs, and git history.

Fails closed (exit code 1) if any generic sensitive pattern is detected:
  - RFC1918 private IPs (10/8, 172.16/12, 192.168/16), APIPA (169.254/16),
    and IPv6 ULA/link-local addresses (fc00::/7, fe80::/10)
  - MAC addresses and AWS 12-digit account ARNs
  - PEM private key headers, API/PAT/package token prefixes, Azure connection
    keys/SAS tokens, JWT bearer tokens, Slack webhooks, and URL credentials
  - Local OS user paths (any Windows drive letter, macOS, Linux) and personal
    consumer email addresses
  - Optional org/project-specific terms supplied outside the repo via
    --blocklist-file or the SANITIZE_EXTRA_TERMS environment variable

Supports --staged for Git pre-commit hook inspection of index blobs, and
--check-commits to scan every commit, annotated tag, and historical/deleted
file blob reachable from any ref across UTF-8, UTF-16, UTF-32, and Latin-1.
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

# Split prefixes and require a non-alphanumeric left boundary so ordinary words
# such as "task-management" or "risk-proj-assessment" do not false-match "sk-".
_SECRET_PATTERN = (
    r"(?<![A-Za-z0-9])(?:"
    + "|".join(
        (
            "".join(["gh", "[opsur]_"]) + r"[A-Za-z0-9]{12,}",
            "".join(["github", "_pat_"]) + r"[A-Za-z0-9_]{12,}",
            "".join(["gl", "pat-"]) + r"[A-Za-z0-9_-]{12,}",
            "".join(["A[KS]", "IA"]) + r"[A-Z0-9]{12,}",
            "".join(["xo", "x[abeoprs]-"]) + r"[A-Za-z0-9-]{12,}",
            "".join(["sk", "-"])
            + r"(?:(?:proj|svcacct|admin|ant)-[A-Za-z0-9_-]{12,}|[A-Za-z0-9]{12,})",
            "".join(["AI", "za"]) + r"[A-Za-z0-9_-]{16,}",
            "".join(["py", "pi-"]) + r"[A-Za-z0-9_-]{16,}",
            "".join(["np", "m_"]) + r"[A-Za-z0-9]{16,}",
            "".join(["h", "f_"]) + r"[A-Za-z0-9]{16,}",
        )
    )
    + r")"
)

_PEM_HEADER = "".join(["-----", "BEGIN "]) + r"[A-Z0-9 ]*" + "".join(["PRIVATE", " KEY-----"])

_SLACK_WEBHOOK = (
    r"https://hooks\.slack\.com/services/T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/[A-Za-z0-9]{16,}"
)

_AZURE_SECRET = (
    r"(?i)\b(?:"
    + "|".join(("".join(["Account", "Key"]), "".join(["SharedAccess", "Signature"])))
    + r")\s*=\s*[A-Za-z0-9+/=_&-]{16,}"
)

_JWT_PATTERN = (
    r"\b" + "".join(["ey", "J"]) + r"[A-Za-z0-9_-]{10,}\."
    + "".join(["ey", "J"]) + r"[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"
)

_GH_PR_PREVIEW_RE = re.compile(
    r"\A(?:tree [0-9a-f]{40}\n)"
    r"(?:parent [0-9a-f]{40}\n){2}"
    r"author [^\n]+\n"
    r"committer GitHub <noreply@github\.com> \d+ [+-]\d{4}\n\n"
    r"Merge [0-9a-f]{40} into [0-9a-f]{40}\s*\Z"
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
        "ipv6_private_or_link_local",
        re.compile(r"(?i)\b(?:f[cd][0-9a-f]{2}|fe[89ab][0-9a-f]):[0-9a-f:]{2,}\b"),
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
    (
        "azure_connection_secret",
        re.compile(_AZURE_SECRET),
    ),
    (
        "jwt_token",
        re.compile(_JWT_PATTERN),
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


def decode_bytes(data: bytes) -> str:
    """Decode arbitrary file bytes to scannable text across UTF-32/UTF-16/UTF-8/Latin-1."""
    if data.startswith((codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE)):
        return data.decode("utf-32", errors="replace")
    if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return data.decode("utf-16", errors="replace")
    if data:
        nul_even, nul_odd = data[::2].count(0), data[1::2].count(0)
        if max(nul_even, nul_odd) * 4 > len(data):
            encoding = "utf-16-le" if nul_odd > nul_even else "utf-16-be"
            return data.decode(encoding, errors="replace")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")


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


def _git(repo_root: Path, *args: str, stdin: bytes | None = None) -> bytes:
    """Run git with check=True so a git failure never looks like a clean scan."""
    return subprocess.run(
        ["git", "-C", str(repo_root), *args],
        input=stdin,
        capture_output=True,
        check=True,
    ).stdout


def _git_tracked_files(repo_root: Path) -> list[Path]:
    out = _git(repo_root, "ls-files", "-z").decode("utf-8", errors="replace")
    return [repo_root / p for p in out.split("\0") if p]


def _git_staged_blobs(repo_root: Path) -> Iterator[tuple[str, str]]:
    """Yield `(source, decoded_text)` for every staged index blob (`:<path>`)."""
    raw_names = _git(
        repo_root, "diff", "--cached", "--name-only", "-z", "--diff-filter=ACMR"
    ).decode("utf-8", errors="replace")
    rel_paths = [p for p in raw_names.split("\0") if p]
    for rel in rel_paths:
        blob = _git(repo_root, "show", f":{rel}")
        yield f"<staged> {rel}", decode_bytes(blob)


def _git_history(repo_root: Path) -> Iterator[tuple[str, str]]:
    """Yield (source, text) for every commit, tag, and blob reachable from any ref."""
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
        text = decode_bytes(stream[start:end])
        if kind == b"commit" and _GH_PR_PREVIEW_RE.match(text):
            continue
        label = name.decode("utf-8", errors="replace") if kind == b"blob" else kind.decode()
        yield f"<history {oid[:10].decode()}> {label}", text


def scan_repo(
    repo_root: Path,
    *,
    check_commits: bool = False,
    staged_only: bool = False,
    extra_terms: Sequence[str] = (),
) -> list[str]:
    findings: list[str] = []
    if staged_only:
        for source, text in _git_staged_blobs(repo_root):
            findings.extend(scan_text(text, source=source, extra_terms=extra_terms))
    else:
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
        "--staged",
        action="store_true",
        help="Scan staged Git index blobs only (suitable for a pre-commit hook).",
    )
    parser.add_argument(
        "--check-commits",
        action="store_true",
        help="Also scan all commits, tags, and historical file versions reachable from any ref.",
    )
    parser.add_argument(
        "--blocklist-file",
        type=Path,
        default=None,
        help="Optional untracked file containing extra private/org terms (one per line).",
    )
    args = parser.parse_args(argv)

    extra_terms = load_extra_terms(args.blocklist_file)
    findings = scan_repo(
        args.repo,
        check_commits=args.check_commits,
        staged_only=args.staged,
        extra_terms=extra_terms,
    )
    if findings:
        for item in findings:
            print(item, file=sys.stderr)
        print(f"sanitize_check FAILED: {len(findings)} finding(s)", file=sys.stderr)
        return 1
    print("sanitize_check PASSED: 0 findings")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
