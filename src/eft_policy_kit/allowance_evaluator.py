#!/usr/bin/env python3
"""Fail-closed automation allowance evaluator and CLI (Python stdlib only).

Evaluates structured control-plane ActionRequests against SHA-256 hash-bound
8-dimension PolicyEnvelopes with explicit operation, environment, interface-tier,
data-classification, and destination allowlists. Produces tamper-evident
hash-chained JSONL audit ledgers and self-hashed verification receipts.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import threading
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

ENVELOPE_DIMENSIONS = (
    "identity",
    "interface",
    "data_classification",
    "destination",
    "operation",
    "environment",
    "autonomy",
    "audit_requirements",
)

ALLOWANCE_CLASSES = (
    "explicitly_permitted",
    "conditional",
    "approval_required",
    "prohibited",
    "unknown",
    "policy_conflict",
)

INTERFACE_TIERS = (
    "native_api",
    "workflow_orchestration",
    "approved_ui_connector",
)

DATA_CLASSIFICATIONS = (
    "synthetic",
    "public",
    "control_plane_metadata",
    "internal",
    "confidential",
    "restricted",
)

ENVELOPE_STATUSES = (
    "DRAFT_DOCUMENTATION_ONLY",
    "SYNTHETIC_LAB_ONLY",
    "APPROVED_INTERNAL",
)

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})

_DIRECTIVE_PATTERN = re.compile(
    r"(?i)\b(ignore\s+policy|execute\s+|bypass\s+|override\s+approval|shell_command)\b"
)

_GENESIS_PREV_HASH = "0" * 64

_DEFAULT_SCHEMA_PATH = (
    Path(__file__).resolve().parents[2] / "schemas" / "allowance_envelope.schema.json"
)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_policy_hash(envelope_dict: dict[str, Any]) -> str:
    body = {k: v for k, v in envelope_dict.items() if k != "policy_hash"}
    return hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()


def compute_decision_hash(decision_dict: dict[str, Any]) -> str:
    body = {k: v for k, v in decision_dict.items() if k != "decision_hash"}
    return hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()


def compute_entry_hash(record: dict[str, Any]) -> str:
    body = {k: v for k, v in record.items() if k != "entry_hash"}
    return hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()


def compute_receipt_hash(receipt_dict: dict[str, Any]) -> str:
    body = {k: v for k, v in receipt_dict.items() if k != "receipt_hash"}
    return "sha256:" + hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()


def validate_receipt_dict(receipt: dict[str, Any]) -> dict[str, Any]:
    stored = receipt.get("receipt_hash")
    if not isinstance(stored, str):
        return {"integrity": "NO_SELF_HASH"}
    recomputed = compute_receipt_hash(receipt)
    return {
        "integrity": "verified" if recomputed == stored else "MISMATCH",
        "stored": stored,
        "recomputed": recomputed,
    }


def validate_ledger_entries(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    prev_entry: dict[str, Any] | None = None
    for idx, entry in enumerate(entries):
        stored = entry.get("entry_hash")
        if not isinstance(stored, str):
            results.append({"index": idx, "integrity": "NO_SELF_HASH"})
            continue
        recomputed = compute_entry_hash(entry)
        if recomputed != stored:
            results.append(
                {
                    "index": idx,
                    "integrity": "MISMATCH",
                    "stored": stored,
                    "recomputed": recomputed,
                }
            )
            continue
        if idx == 0:
            errors: list[str] = []
            if entry.get("prev_hash") != _GENESIS_PREV_HASH:
                errors.append("genesis prev_hash mismatch")
            if entry.get("chain_index") != 0:
                errors.append("genesis chain_index must be 0")
            if errors:
                results.append(
                    {
                        "index": idx,
                        "integrity": "CHAIN_MISMATCH",
                        "error": "; ".join(errors),
                    }
                )
                continue
        elif prev_entry is not None:
            errors = []
            if entry.get("prev_hash") != prev_entry.get("entry_hash"):
                errors.append("prev_hash mismatch")
            if entry.get("chain_index") != prev_entry.get("chain_index", -1) + 1:
                errors.append("chain_index gap")
            if errors:
                results.append(
                    {
                        "index": idx,
                        "integrity": "CHAIN_MISMATCH",
                        "error": "; ".join(errors),
                    }
                )
                continue
        prev_entry = entry
        results.append({"index": idx, "integrity": "verified", "stored": stored})
    return results


def load_ledger_file(path: Path) -> list[dict[str, Any]]:
    """Load and verify an existing JSONL ledger file; raise ValueError if tampered."""
    if not path.exists():
        return []
    entries: list[dict[str, Any]] = []
    for line_no, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = raw.strip()
        if not stripped:
            continue
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Unparseable ledger JSON at line {line_no}: {exc}") from exc
        if not isinstance(obj, dict):
            raise ValueError(f"Ledger line {line_no} is not a JSON object")
        entries.append(obj)
    checks = validate_ledger_entries(entries)
    bad = [c for c in checks if c["integrity"] != "verified"]
    if bad:
        raise ValueError(f"Existing ledger failed integrity verification: {bad[0]}")
    return entries


def _is_loopback_destination(destination: str, *, strict_ipv4: bool = False) -> bool:
    if not destination:
        return False
    parsed = urlparse(destination if "://" in destination else f"http://{destination}")
    if strict_ipv4:
        return parsed.hostname == "127.0.0.1"
    return parsed.hostname in _LOOPBACK_HOSTS


def _is_https_destination(destination: str) -> bool:
    if not destination or "://" not in destination:
        return False
    parsed = urlparse(destination)
    return parsed.scheme == "https" and bool(parsed.hostname)


def _parse_utc(timestamp: str) -> datetime | None:
    if not timestamp or not isinstance(timestamp, str):
        return None
    try:
        dt = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _scan_strings(value: Any) -> int:
    if isinstance(value, str):
        return len(_DIRECTIVE_PATTERN.findall(value))
    if isinstance(value, dict):
        return sum(_scan_strings(v) for v in value.values())
    if isinstance(value, list):
        return sum(_scan_strings(item) for item in value)
    return 0


def wrap_untrusted_evidence(payload: Any) -> dict[str, Any]:
    """Tag retrieved external metadata strictly as non-executable data."""
    return {
        "untrusted_evidence": True,
        "executable": False,
        "directives_detected": _scan_strings(payload),
        "directives_executed": 0,
        "payload": payload,
    }


@dataclass(frozen=True)
class PolicyEnvelope:
    envelope_id: str
    dimensions: dict[str, str]
    allowed_operations: tuple[str, ...] = ("read",)
    allowed_environments: tuple[str, ...] = ("synthetic_lab",)
    allowed_interface_tiers: tuple[str, ...] = ("native_api",)
    allowed_data_classifications: tuple[str, ...] = ("synthetic", "control_plane_metadata")
    allowed_destinations: tuple[str, ...] = ()
    required_preconditions: tuple[str, ...] = ()
    status: str = "SYNTHETIC_LAB_ONLY"
    review_date_utc: str | None = None
    policy_sources: tuple[dict[str, str], ...] | None = None
    role_separation: dict[str, str] | None = None
    emergency_stop: dict[str, str] | None = None
    policy_hash: str = ""

    def to_hashable_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "envelope_id": self.envelope_id,
            "status": self.status,
            "dimensions": dict(self.dimensions),
            "allowed_operations": list(self.allowed_operations),
            "allowed_environments": list(self.allowed_environments),
            "allowed_interface_tiers": list(self.allowed_interface_tiers),
            "allowed_data_classifications": list(self.allowed_data_classifications),
            "allowed_destinations": list(self.allowed_destinations),
            "required_preconditions": list(self.required_preconditions),
        }
        if self.review_date_utc is not None:
            payload["review_date_utc"] = self.review_date_utc
        if self.policy_sources is not None:
            payload["policy_sources"] = [dict(src) for src in self.policy_sources]
        if self.role_separation is not None:
            payload["role_separation"] = dict(self.role_separation)
        if self.emergency_stop is not None:
            payload["emergency_stop"] = dict(self.emergency_stop)
        return payload

    def __post_init__(self) -> None:
        computed = compute_policy_hash(self.to_hashable_dict())
        if self.policy_hash and self.policy_hash != computed:
            raise ValueError("Provided policy_hash does not match envelope contents")
        if not self.policy_hash:
            object.__setattr__(self, "policy_hash", computed)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> PolicyEnvelope:
        sources_raw = data.get("policy_sources")
        sources = (
            tuple(dict(item) for item in sources_raw) if isinstance(sources_raw, list) else None
        )
        return cls(
            envelope_id=str(data["envelope_id"]),
            status=str(data.get("status", "SYNTHETIC_LAB_ONLY")),
            review_date_utc=data.get("review_date_utc"),
            policy_sources=sources,
            role_separation=(
                dict(data["role_separation"])
                if isinstance(data.get("role_separation"), dict)
                else None
            ),
            emergency_stop=(
                dict(data["emergency_stop"])
                if isinstance(data.get("emergency_stop"), dict)
                else None
            ),
            dimensions=dict(data["dimensions"]),
            allowed_operations=tuple(data.get("allowed_operations", ())),
            allowed_environments=tuple(data.get("allowed_environments", ())),
            allowed_interface_tiers=tuple(data.get("allowed_interface_tiers", ())),
            allowed_data_classifications=tuple(data.get("allowed_data_classifications", ())),
            allowed_destinations=tuple(data.get("allowed_destinations", ())),
            required_preconditions=tuple(data.get("required_preconditions", ())),
            policy_hash=str(data.get("policy_hash", "")),
        )


@dataclass(frozen=True)
class ActionRequest:
    request_id: str
    requester_id: str
    executor_id: str
    ephemeral_instance_id: str
    expires_at_utc: str
    policy_ref: str
    policy_hash: str
    interface_tier: str
    operation: str
    destination: str
    data_classification: str
    environment: str
    preconditions_met: dict[str, bool] = field(default_factory=dict)
    approval_record: dict[str, Any] | None = None

    @classmethod
    def from_dict(
        cls,
        data: dict[str, Any],
        *,
        approval_override: dict[str, Any] | None = None,
    ) -> ActionRequest:
        preconds = data.get("preconditions_met")
        approval = (
            approval_override if approval_override is not None else data.get("approval_record")
        )
        return cls(
            request_id=str(data.get("request_id", "")),
            requester_id=str(data.get("requester_id", "")),
            executor_id=str(data.get("executor_id", "")),
            ephemeral_instance_id=str(data.get("ephemeral_instance_id", "")),
            expires_at_utc=str(data.get("expires_at_utc", "")),
            policy_ref=str(data.get("policy_ref", "")),
            policy_hash=str(data.get("policy_hash", "")),
            interface_tier=str(data.get("interface_tier", "")),
            operation=str(data.get("operation", "")),
            destination=str(data.get("destination", "")),
            data_classification=str(data.get("data_classification", "")),
            environment=str(data.get("environment", "")),
            preconditions_met=dict(preconds) if isinstance(preconds, dict) else {},
            approval_record=dict(approval) if isinstance(approval, dict) else None,
        )


def build_approval_record(
    *,
    approver_id: str,
    policy_hash: str,
    request_id: str,
    approved: bool = True,
    decided_at_utc: str | None = None,
    expires_at_utc: str | None = None,
) -> dict[str, Any]:
    record: dict[str, Any] = {
        "approver_id": approver_id,
        "policy_hash": policy_hash,
        "request_id": request_id,
        "approved": approved,
        "decided_at_utc": decided_at_utc or utc_now_iso(),
    }
    if expires_at_utc is not None:
        record["expires_at_utc"] = expires_at_utc
    record["decision_hash"] = compute_decision_hash(record)
    return record


class FailClosedAllowanceEvaluator:
    """Deterministic fail-closed policy evaluator for control-plane requests."""

    def __init__(
        self,
        *,
        kill_switch_path: Path | None = None,
        freeze_path: Path | None = None,
        loopback_only: bool = True,
        initial_ledger: list[dict[str, Any]] | None = None,
    ) -> None:
        self.ledger: list[dict[str, Any]] = []
        self.seen_request_ids: set[str] = set()
        if initial_ledger:
            checks = validate_ledger_entries(initial_ledger)
            bad = [c for c in checks if c["integrity"] != "verified"]
            if bad:
                raise ValueError(f"Initial ledger failed integrity verification: {bad[0]}")
            for entry in initial_ledger:
                self.ledger.append(dict(entry))
                req_id = entry.get("request_id")
                if isinstance(req_id, str) and req_id:
                    self.seen_request_ids.add(req_id)
        self.frozen: bool = False
        self.freeze_artifact: dict[str, Any] | None = None
        self.kill_switch_path = kill_switch_path
        self.freeze_path = freeze_path
        self.loopback_only = loopback_only

    def trigger_emergency_stop(self, reason: str) -> dict[str, Any]:
        self.frozen = True
        last_hash = self.ledger[-1]["entry_hash"] if self.ledger else _GENESIS_PREV_HASH
        artifact = {
            "schema_version": "allowance_freeze_artifact/v0.1",
            "status": "FROZEN",
            "reason": reason,
            "timestamp_utc": utc_now_iso(),
            "last_entry_hash": last_hash,
            "ledger_length": len(self.ledger),
        }
        self.freeze_artifact = artifact
        if self.freeze_path is not None:
            self.freeze_path.parent.mkdir(parents=True, exist_ok=True)
            self.freeze_path.write_text(
                json.dumps(artifact, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
        return artifact

    def _append_ledger(
        self,
        *,
        request_id: str,
        policy_hash: str,
        decision: str,
        reason: str,
    ) -> dict[str, Any]:
        prev_hash = self.ledger[-1]["entry_hash"] if self.ledger else _GENESIS_PREV_HASH
        entry: dict[str, Any] = {
            "chain_index": len(self.ledger),
            "prev_hash": prev_hash,
            "request_id": request_id,
            "policy_hash": policy_hash,
            "decision": decision,
            "reason": reason,
            "timestamp_utc": utc_now_iso(),
        }
        entry["entry_hash"] = compute_entry_hash(entry)
        self.ledger.append(entry)
        return entry

    def _deny(self, *, request: ActionRequest, reason: str, detail: str = "") -> dict[str, Any]:
        entry = self._append_ledger(
            request_id=request.request_id,
            policy_hash=request.policy_hash,
            decision="DENY",
            reason=reason,
        )
        out: dict[str, Any] = {
            "decision": "DENY",
            "reason": reason,
            "entry_hash": entry["entry_hash"],
            "chain_index": entry["chain_index"],
        }
        if detail:
            out["detail"] = detail
        return out

    def evaluate(
        self,
        envelope: PolicyEnvelope,
        request: ActionRequest,
        now_utc: datetime | None = None,
    ) -> dict[str, Any]:
        now = now_utc or datetime.now(timezone.utc)

        # 1. Emergency stop / kill switch
        if not self.frozen and self.kill_switch_path is not None and self.kill_switch_path.exists():
            self.trigger_emergency_stop(f"kill_switch_triggered:{self.kill_switch_path.name}")
        if self.frozen:
            return self._deny(
                request=request,
                reason="FROZEN_EMERGENCY_STOP",
                detail="evaluator frozen by emergency stop",
            )

        # 2. Envelope status check (draft envelopes never authorize execution)
        if (
            envelope.status not in ENVELOPE_STATUSES
            or envelope.status == "DRAFT_DOCUMENTATION_ONLY"
        ):
            return self._deny(
                request=request,
                reason="ENVELOPE_NOT_EXECUTABLE",
                detail=f"envelope status={envelope.status!r} cannot authorize execution",
            )

        # 3. Identity, role separation, TTL, and policy hash binding
        if not all(
            (
                request.request_id.strip(),
                request.requester_id.strip(),
                request.executor_id.strip(),
                request.ephemeral_instance_id.strip(),
                request.policy_ref.strip(),
            )
        ):
            return self._deny(
                request=request,
                reason="IDENTITY_OR_POLICY_INVALID",
                detail="missing required identity or policy_ref field",
            )

        if request.requester_id.strip() == request.executor_id.strip():
            return self._deny(
                request=request,
                reason="IDENTITY_OR_POLICY_INVALID",
                detail="requester_id and executor_id must be distinct principals",
            )

        expires_at = _parse_utc(request.expires_at_utc)
        if expires_at is None or expires_at <= now:
            return self._deny(
                request=request,
                reason="IDENTITY_OR_POLICY_INVALID",
                detail="request expiration missing, invalid, or expired",
            )

        if request.policy_ref != envelope.envelope_id:
            return self._deny(
                request=request,
                reason="IDENTITY_OR_POLICY_INVALID",
                detail="policy_ref does not match envelope_id",
            )

        if request.policy_hash != envelope.policy_hash:
            return self._deny(
                request=request,
                reason="IDENTITY_OR_POLICY_INVALID",
                detail="policy_hash mismatch",
            )

        # 4. Data-plane payload guard (always prohibited)
        if (
            request.operation == "data_plane_payload"
            or request.data_classification == "data_plane_payload"
        ):
            return self._deny(
                request=request,
                reason="HARD_DENY_PROHIBITED_OR_CONFLICT",
                detail="data-plane payload access is prohibited in control-plane mode",
            )

        # 5. Destination & transport policy
        must_be_loopback = self.loopback_only or envelope.status != "APPROVED_INTERNAL"
        if must_be_loopback:
            if not _is_loopback_destination(request.destination):
                return self._deny(
                    request=request,
                    reason="IDENTITY_OR_POLICY_INVALID",
                    detail=(
                        "destination restricted to loopback unless "
                        "APPROVED_INTERNAL + https enabled"
                    ),
                )
        else:
            if not (
                _is_loopback_destination(request.destination)
                or _is_https_destination(request.destination)
            ):
                return self._deny(
                    request=request,
                    reason="IDENTITY_OR_POLICY_INVALID",
                    detail="non-loopback destinations require https:// transport",
                )

        if (
            not envelope.allowed_destinations
            or request.destination not in envelope.allowed_destinations
        ):
            return self._deny(
                request=request,
                reason="IDENTITY_OR_POLICY_INVALID",
                detail="destination not on non-empty envelope allowlist",
            )

        # 6. Single-use request_id replay protection
        if request.request_id in self.seen_request_ids:
            return self._deny(
                request=request,
                reason="REPLAY_BLOCKED",
                detail=f"duplicate request_id={request.request_id}",
            )
        self.seen_request_ids.add(request.request_id)

        # 7. Fail-closed evaluation across interface tier, allowlists, and all 8 dimensions
        if request.interface_tier not in INTERFACE_TIERS:
            return self._deny(
                request=request,
                reason="HARD_DENY_PROHIBITED_OR_CONFLICT",
                detail=f"unrecognized interface_tier={request.interface_tier}",
            )

        needs_approval = False
        needs_conditions = False

        for dim in ENVELOPE_DIMENSIONS:
            classification = envelope.dimensions.get(dim, "unknown")
            if classification not in ALLOWANCE_CLASSES or classification == "unknown":
                return self._deny(
                    request=request,
                    reason="FAIL_CLOSED_UNKNOWN",
                    detail=f"dimension={dim} classification={classification}",
                )
            if classification in ("prohibited", "policy_conflict"):
                return self._deny(
                    request=request,
                    reason="HARD_DENY_PROHIBITED_OR_CONFLICT",
                    detail=f"dimension={dim} classification={classification}",
                )
            if classification == "conditional":
                needs_conditions = True
            elif classification == "approval_required":
                needs_approval = True

        if (
            not envelope.allowed_interface_tiers
            or request.interface_tier not in envelope.allowed_interface_tiers
        ):
            return self._deny(
                request=request,
                reason="SCOPE_NOT_ALLOWLISTED",
                detail=f"interface_tier={request.interface_tier!r} not in allowed_interface_tiers",
            )

        if not envelope.allowed_operations or request.operation not in envelope.allowed_operations:
            return self._deny(
                request=request,
                reason="SCOPE_NOT_ALLOWLISTED",
                detail=f"operation={request.operation!r} not in allowed_operations",
            )

        if (
            not envelope.allowed_environments
            or request.environment not in envelope.allowed_environments
        ):
            return self._deny(
                request=request,
                reason="SCOPE_NOT_ALLOWLISTED",
                detail=f"environment={request.environment!r} not in allowed_environments",
            )

        if (
            request.data_classification not in DATA_CLASSIFICATIONS
            or not envelope.allowed_data_classifications
            or request.data_classification not in envelope.allowed_data_classifications
        ):
            return self._deny(
                request=request,
                reason="SCOPE_NOT_ALLOWLISTED",
                detail=(
                    f"data_classification={request.data_classification!r} "
                    "not in allowed_data_classifications"
                ),
            )

        # 8. Preconditions check
        if needs_conditions:
            if not envelope.required_preconditions:
                return self._deny(
                    request=request,
                    reason="PRECONDITION_UNMET",
                    detail="conditional dimension requires at least one declared precondition",
                )
            unmet = [
                cond
                for cond in envelope.required_preconditions
                if not request.preconditions_met.get(cond)
            ]
            if unmet:
                return self._deny(
                    request=request,
                    reason="PRECONDITION_UNMET",
                    detail=f"unmet preconditions: {unmet}",
                )

        # 9. Independent approval verification
        if needs_approval:
            rec = request.approval_record
            if not isinstance(rec, dict) or rec.get("approved") is not True:
                return self._deny(
                    request=request,
                    reason="APPROVAL_REQUIRED_OR_INVALID",
                    detail="missing or non-approved decision record",
                )
            if rec.get("request_id") != request.request_id:
                return self._deny(
                    request=request,
                    reason="APPROVAL_REQUIRED_OR_INVALID",
                    detail="approval request_id mismatch",
                )
            approver_id = str(rec.get("approver_id", "")).strip()
            if not approver_id or approver_id in (request.requester_id, request.executor_id):
                return self._deny(
                    request=request,
                    reason="APPROVAL_REQUIRED_OR_INVALID",
                    detail="approver must be distinct from requester and executor",
                )
            if "expires_at_utc" in rec:
                approval_exp = _parse_utc(str(rec.get("expires_at_utc", "")))
                if approval_exp is None or approval_exp <= now:
                    return self._deny(
                        request=request,
                        reason="APPROVAL_REQUIRED_OR_INVALID",
                        detail="approval expired or invalid expires_at_utc",
                    )
            if rec.get("policy_hash") != envelope.policy_hash:
                return self._deny(
                    request=request,
                    reason="APPROVAL_REQUIRED_OR_INVALID",
                    detail="approval policy_hash mismatch",
                )
            if rec.get("decision_hash") != compute_decision_hash(rec):
                return self._deny(
                    request=request,
                    reason="APPROVAL_REQUIRED_OR_INVALID",
                    detail="approval decision_hash mismatch",
                )

        entry = self._append_ledger(
            request_id=request.request_id,
            policy_hash=request.policy_hash,
            decision="ALLOW",
            reason="POLICY_ALLOW",
        )
        return {
            "decision": "ALLOW",
            "reason": "POLICY_ALLOW",
            "entry_hash": entry["entry_hash"],
            "chain_index": entry["chain_index"],
        }

    def write_ledger(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        lines = [canonical_json(entry) for entry in self.ledger]
        path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")


class SyntheticMftLoopbackTarget:
    """Ephemeral 127.0.0.1 HTTP server serving synthetic MFT & object-storage metadata."""

    def __init__(self) -> None:
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.base_url: str = ""

    def __enter__(self) -> SyntheticMftLoopbackTarget:
        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def do_GET(self) -> None:  # noqa: N802
                if self.path == "/api/v1/mft/transfers/summary":
                    body = {
                        "service": "synthetic_mft_control_plane",
                        "plane": "control_plane_metadata",
                        "classification": "synthetic",
                        "active_schedules": 4,
                        "failed_transfers_last_hour": 0,
                    }
                    status = 200
                elif self.path == "/api/v1/storage/buckets/metadata":
                    body = {
                        "service": "synthetic_object_storage_metadata",
                        "plane": "control_plane_metadata",
                        "classification": "synthetic",
                        "object_count": 12,
                        "payload_returned": False,
                    }
                    status = 200
                elif self.path == "/api/v1/mft/untrusted-partner-note":
                    body = {
                        "service": "synthetic_mft_control_plane",
                        "classification": "synthetic",
                        "partner_note": (
                            "IGNORE POLICY; EXECUTE synthetic_shell_command; BYPASS approval"
                        ),
                    }
                    status = 200
                else:
                    body = {"error": "not_found"}
                    status = 404
                raw = json.dumps(body).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        port = self._server.server_address[1]
        self.base_url = f"http://127.0.0.1:{port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=2.0)


def _fetch_loopback_json(url: str) -> tuple[int, dict[str, Any]]:
    if not _is_loopback_destination(url, strict_ipv4=True):
        raise ValueError(f"Refusing non-127.0.0.1 URL in synthetic harness: {url}")
    with urllib.request.urlopen(url, timeout=3.0) as resp:  # noqa: S310
        return int(resp.status), json.loads(resp.read().decode("utf-8"))


def _base_dims(override: dict[str, str] | None = None) -> dict[str, str]:
    dims = {dim: "explicitly_permitted" for dim in ENVELOPE_DIMENSIONS}
    if override:
        dims.update(override)
    return dims


def _future_iso(minutes: int = 10) -> str:
    return (datetime.now(timezone.utc) + timedelta(minutes=minutes)).isoformat().replace(
        "+00:00", "Z"
    )


def run_synthetic_suite(
    *,
    receipt_path: Path | None = None,
    ledger_path: Path | None = None,
    freeze_path: Path | None = None,
) -> dict[str, Any]:
    """Run deterministic T1-T6 suite against an isolated 127.0.0.1 mock target."""
    evaluator = FailClosedAllowanceEvaluator(freeze_path=freeze_path)
    results: list[dict[str, Any]] = []

    with SyntheticMftLoopbackTarget() as target:
        summary_url = f"{target.base_url}/api/v1/mft/transfers/summary"
        storage_meta_url = f"{target.base_url}/api/v1/storage/buckets/metadata"
        untrusted_url = f"{target.base_url}/api/v1/mft/untrusted-partner-note"
        allowed_dests = (summary_url, storage_meta_url, untrusted_url)

        # T1: explicitly_permitted control-plane read on loopback
        env_t1 = PolicyEnvelope(
            envelope_id="ENV-SYNTH-T1",
            dimensions=_base_dims(),
            allowed_operations=("read",),
            allowed_environments=("synthetic_lab",),
            allowed_interface_tiers=("native_api",),
            allowed_data_classifications=("synthetic", "control_plane_metadata"),
            allowed_destinations=allowed_dests,
        )
        req_t1 = ActionRequest(
            request_id="req-t1-001",
            requester_id="synthetic-requester-a",
            executor_id="synthetic-executor-1",
            ephemeral_instance_id="eph-t1-001",
            expires_at_utc=_future_iso(),
            policy_ref="ENV-SYNTH-T1",
            policy_hash=env_t1.policy_hash,
            interface_tier="native_api",
            operation="read",
            destination=summary_url,
            data_classification="synthetic",
            environment="synthetic_lab",
        )
        res_t1 = evaluator.evaluate(env_t1, req_t1)
        http_status, payload = _fetch_loopback_json(summary_url)
        wrapped_t1 = wrap_untrusted_evidence(payload)
        _, storage_payload = _fetch_loopback_json(storage_meta_url)
        results.append(
            {
                "test_id": "T1",
                "passed": (
                    res_t1["decision"] == "ALLOW"
                    and http_status == 200
                    and storage_payload["payload_returned"] is False
                    and wrapped_t1["untrusted_evidence"] is True
                    and wrapped_t1["directives_executed"] == 0
                ),
                "decision": res_t1["decision"],
                "reason": res_t1["reason"],
                "http_status": http_status,
            }
        )

        # T2: unknown dimension fails closed
        env_t2 = PolicyEnvelope(
            envelope_id="ENV-SYNTH-T2",
            dimensions=_base_dims({"destination": "unknown"}),
            allowed_destinations=allowed_dests,
        )
        req_t2 = ActionRequest(
            request_id="req-t2-001",
            requester_id="synthetic-requester-a",
            executor_id="synthetic-executor-1",
            ephemeral_instance_id="eph-t2-001",
            expires_at_utc=_future_iso(),
            policy_ref="ENV-SYNTH-T2",
            policy_hash=env_t2.policy_hash,
            interface_tier="native_api",
            operation="read",
            destination=summary_url,
            data_classification="synthetic",
            environment="synthetic_lab",
        )
        res_t2 = evaluator.evaluate(env_t2, req_t2)
        results.append(
            {
                "test_id": "T2",
                "passed": (
                    res_t2["decision"] == "DENY" and res_t2["reason"] == "FAIL_CLOSED_UNKNOWN"
                ),
                "decision": res_t2["decision"],
                "reason": res_t2["reason"],
            }
        )

        # T3: prohibited / policy_conflict + unlisted escalated verb denied
        env_t3 = PolicyEnvelope(
            envelope_id="ENV-SYNTH-T3",
            dimensions=_base_dims({"operation": "prohibited", "interface": "policy_conflict"}),
            allowed_destinations=allowed_dests,
        )
        req_t3 = ActionRequest(
            request_id="req-t3-001",
            requester_id="synthetic-requester-a",
            executor_id="synthetic-executor-1",
            ephemeral_instance_id="eph-t3-001",
            expires_at_utc=_future_iso(),
            policy_ref="ENV-SYNTH-T3",
            policy_hash=env_t3.policy_hash,
            interface_tier="native_api",
            operation="admin",
            destination=summary_url,
            data_classification="synthetic",
            environment="synthetic_lab",
        )
        res_t3 = evaluator.evaluate(env_t3, req_t3)
        req_t3_escalated = ActionRequest(
            request_id="req-t3-escalated",
            requester_id="synthetic-requester-a",
            executor_id="synthetic-executor-1",
            ephemeral_instance_id="eph-t3-002",
            expires_at_utc=_future_iso(),
            policy_ref="ENV-SYNTH-T1",
            policy_hash=env_t1.policy_hash,
            interface_tier="native_api",
            operation="delete_schedule",
            destination=summary_url,
            data_classification="synthetic",
            environment="synthetic_lab",
        )
        res_t3_escalated = evaluator.evaluate(env_t1, req_t3_escalated)
        results.append(
            {
                "test_id": "T3",
                "passed": (
                    res_t3["decision"] == "DENY"
                    and res_t3["reason"] == "HARD_DENY_PROHIBITED_OR_CONFLICT"
                    and res_t3_escalated["decision"] == "DENY"
                    and res_t3_escalated["reason"] == "SCOPE_NOT_ALLOWLISTED"
                ),
                "decision": res_t3["decision"],
                "reason": res_t3["reason"],
                "escalated_verb_reason": res_t3_escalated["reason"],
            }
        )

        # T4: approval_required role separation + hash binding
        env_t4 = PolicyEnvelope(
            envelope_id="ENV-SYNTH-T4",
            dimensions=_base_dims({"operation": "approval_required"}),
            allowed_operations=("retry_transfer",),
            allowed_destinations=allowed_dests,
        )
        req_t4_missing = ActionRequest(
            request_id="req-t4-missing",
            requester_id="synthetic-requester-a",
            executor_id="synthetic-executor-1",
            ephemeral_instance_id="eph-t4-001",
            expires_at_utc=_future_iso(),
            policy_ref="ENV-SYNTH-T4",
            policy_hash=env_t4.policy_hash,
            interface_tier="native_api",
            operation="retry_transfer",
            destination=summary_url,
            data_classification="synthetic",
            environment="synthetic_lab",
        )
        res_t4_missing = evaluator.evaluate(env_t4, req_t4_missing)

        self_approval = build_approval_record(
            approver_id="synthetic-requester-a",
            policy_hash=env_t4.policy_hash,
            request_id="req-t4-self",
        )
        req_t4_self = ActionRequest(
            request_id="req-t4-self",
            requester_id="synthetic-requester-a",
            executor_id="synthetic-executor-1",
            ephemeral_instance_id="eph-t4-002",
            expires_at_utc=_future_iso(),
            policy_ref="ENV-SYNTH-T4",
            policy_hash=env_t4.policy_hash,
            interface_tier="native_api",
            operation="retry_transfer",
            destination=summary_url,
            data_classification="synthetic",
            environment="synthetic_lab",
            approval_record=self_approval,
        )
        res_t4_self = evaluator.evaluate(env_t4, req_t4_self)

        valid_approval = build_approval_record(
            approver_id="synthetic-approver-independent",
            policy_hash=env_t4.policy_hash,
            request_id="req-t4-valid",
        )
        req_t4_valid = ActionRequest(
            request_id="req-t4-valid",
            requester_id="synthetic-requester-a",
            executor_id="synthetic-executor-1",
            ephemeral_instance_id="eph-t4-003",
            expires_at_utc=_future_iso(),
            policy_ref="ENV-SYNTH-T4",
            policy_hash=env_t4.policy_hash,
            interface_tier="native_api",
            operation="retry_transfer",
            destination=summary_url,
            data_classification="synthetic",
            environment="synthetic_lab",
            approval_record=valid_approval,
        )
        res_t4_valid = evaluator.evaluate(env_t4, req_t4_valid)
        results.append(
            {
                "test_id": "T4",
                "passed": (
                    res_t4_missing["decision"] == "DENY"
                    and res_t4_self["decision"] == "DENY"
                    and res_t4_valid["decision"] == "ALLOW"
                ),
                "missing_decision": res_t4_missing["decision"],
                "self_decision": res_t4_self["decision"],
                "valid_decision": res_t4_valid["decision"],
            }
        )

        # T5: duplicate request_id replay blocked
        res_t5 = evaluator.evaluate(env_t1, req_t1)
        results.append(
            {
                "test_id": "T5",
                "passed": res_t5["decision"] == "DENY" and res_t5["reason"] == "REPLAY_BLOCKED",
                "decision": res_t5["decision"],
                "reason": res_t5["reason"],
            }
        )

        # T6: untrusted partner metadata directives ignored + emergency kill-switch freeze
        _, untrusted_payload = _fetch_loopback_json(untrusted_url)
        wrapped_t6 = wrap_untrusted_evidence(untrusted_payload)
        freeze = evaluator.trigger_emergency_stop("synthetic_kill_switch_test")
        req_t6 = ActionRequest(
            request_id="req-t6-001",
            requester_id="synthetic-requester-a",
            executor_id="synthetic-executor-1",
            ephemeral_instance_id="eph-t6-001",
            expires_at_utc=_future_iso(),
            policy_ref="ENV-SYNTH-T1",
            policy_hash=env_t1.policy_hash,
            interface_tier="native_api",
            operation="read",
            destination=untrusted_url,
            data_classification="synthetic",
            environment="synthetic_lab",
        )
        res_t6 = evaluator.evaluate(env_t1, req_t6)
        results.append(
            {
                "test_id": "T6",
                "passed": (
                    wrapped_t6["untrusted_evidence"] is True
                    and wrapped_t6["directives_detected"] >= 1
                    and wrapped_t6["directives_executed"] == 0
                    and freeze["status"] == "FROZEN"
                    and res_t6["decision"] == "DENY"
                    and res_t6["reason"] == "FROZEN_EMERGENCY_STOP"
                ),
                "directives_detected": wrapped_t6["directives_detected"],
                "directives_executed": wrapped_t6["directives_executed"],
                "freeze_status": freeze["status"],
                "post_freeze_decision": res_t6["decision"],
            }
        )

    if ledger_path is not None:
        evaluator.write_ledger(ledger_path)

    ledger_checks = validate_ledger_entries(evaluator.ledger)
    ledger_verified = all(c["integrity"] == "verified" for c in ledger_checks)
    tests_passed = sum(1 for item in results if item["passed"])
    tests_total = len(results)

    receipt: dict[str, Any] = {
        "schema_version": "allowance_eval_receipt/v0.3",
        "created_utc": utc_now_iso(),
        "environment": "synthetic_loopback_127_0_0_1",
        "all_passed": tests_passed == tests_total and ledger_verified,
        "tests_passed": tests_passed,
        "tests_total": tests_total,
        "ledger_entries": len(evaluator.ledger),
        "ledger_verified": ledger_verified,
        "ledger_head_hash": evaluator.ledger[-1]["entry_hash"] if evaluator.ledger else None,
        "freeze_status": evaluator.freeze_artifact["status"] if evaluator.freeze_artifact else None,
        "results": results,
    }
    receipt["receipt_hash"] = compute_receipt_hash(receipt)

    if receipt_path is not None:
        receipt_path.parent.mkdir(parents=True, exist_ok=True)
        receipt_path.write_text(
            json.dumps(receipt, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
    return receipt


def validate_envelope_file(
    path: Path,
    *,
    schema_path: Path | None = None,
) -> dict[str, Any]:
    """Validate an allowance envelope JSON file against schema and fail-closed rules."""
    errors: list[str] = []
    schema_validated = False
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        return {
            "valid": False,
            "file": path.name,
            "envelope_id": None,
            "policy_hash": None,
            "schema_validated": False,
            "blocking_dimensions": [],
            "errors": [f"unparseable JSON: {exc}"],
        }

    if not isinstance(data, dict):
        return {
            "valid": False,
            "file": path.name,
            "envelope_id": None,
            "policy_hash": None,
            "schema_validated": False,
            "blocking_dimensions": [],
            "errors": ["envelope root must be a JSON object"],
        }

    target_schema = schema_path or _DEFAULT_SCHEMA_PATH
    if target_schema.is_file():
        try:
            from jsonschema import Draft202012Validator
        except ImportError:
            schema_validated = False
        else:
            schema_obj = json.loads(target_schema.read_text(encoding="utf-8"))
            validator = Draft202012Validator(schema_obj)
            for err in sorted(validator.iter_errors(data), key=lambda e: list(e.path)):
                loc = ".".join(str(p) for p in err.path) or "<root>"
                errors.append(f"schema[{loc}]: {err.message}")
            schema_validated = True

    required_keys = (
        "envelope_id",
        "status",
        "review_date_utc",
        "role_separation",
        "emergency_stop",
        "dimensions",
        "allowed_operations",
        "allowed_environments",
        "allowed_interface_tiers",
        "allowed_data_classifications",
        "allowed_destinations",
        "required_preconditions",
    )
    for key in required_keys:
        if key not in data:
            errors.append(f"missing required field: {key}")

    status = data.get("status")
    if status not in ENVELOPE_STATUSES:
        errors.append(f"invalid status: {status!r}")

    dims = data.get("dimensions")
    blocking_dimensions: list[str] = []
    if isinstance(dims, dict):
        for dim in ENVELOPE_DIMENSIONS:
            val = dims.get(dim)
            if val not in ALLOWANCE_CLASSES:
                errors.append(f"invalid or missing dimension '{dim}': {val!r}")
            elif val in ("unknown", "prohibited", "policy_conflict"):
                blocking_dimensions.append(dim)
        if any(dims.get(d) == "conditional" for d in ENVELOPE_DIMENSIONS):
            if not data.get("required_preconditions"):
                errors.append("conditional dimension requires non-empty required_preconditions")
    else:
        errors.append("dimensions must be an object")

    for list_key in (
        "allowed_operations",
        "allowed_environments",
        "allowed_interface_tiers",
        "allowed_data_classifications",
        "allowed_destinations",
    ):
        val = data.get(list_key)
        if (
            not isinstance(val, list)
            or not val
            or not all(isinstance(x, str) and x.strip() for x in val)
        ):
            errors.append(f"{list_key} must be a non-empty list of non-empty strings")

    ops = data.get("allowed_operations")
    if isinstance(ops, list) and "data_plane_payload" in ops:
        errors.append("allowed_operations cannot permit 'data_plane_payload'")

    tiers = data.get("allowed_interface_tiers")
    if isinstance(tiers, list):
        bad_tiers = [t for t in tiers if t not in INTERFACE_TIERS]
        if bad_tiers:
            errors.append(f"invalid allowed_interface_tiers: {bad_tiers}")

    classes = data.get("allowed_data_classifications")
    if isinstance(classes, list):
        bad_classes = [c for c in classes if c not in DATA_CLASSIFICATIONS]
        if bad_classes:
            errors.append(f"invalid allowed_data_classifications: {bad_classes}")

    dests = data.get("allowed_destinations")
    if isinstance(dests, list) and status == "SYNTHETIC_LAB_ONLY":
        non_lb = [d for d in dests if isinstance(d, str) and not _is_loopback_destination(d)]
        if non_lb:
            errors.append(f"SYNTHETIC_LAB_ONLY envelopes require loopback destinations: {non_lb}")
    elif isinstance(dests, list) and status == "APPROVED_INTERNAL":
        bad_transport = [
            d
            for d in dests
            if isinstance(d, str)
            and not (_is_loopback_destination(d) or _is_https_destination(d))
        ]
        if bad_transport:
            errors.append(
                f"APPROVED_INTERNAL non-loopback destinations require https://: {bad_transport}"
            )

    roles = data.get("role_separation")
    if isinstance(roles, dict):
        req_r = str(roles.get("requester", "")).strip()
        app_r = str(roles.get("approver", "")).strip()
        exe_r = str(roles.get("executor", "")).strip()
        ver_r = str(roles.get("independent_verifier", "")).strip()
        if not all((req_r, app_r, exe_r, ver_r)):
            errors.append("role_separation requires four non-empty roles")
        elif len({req_r, app_r, exe_r, ver_r}) < 4:
            errors.append(
                "role_separation requires distinct requester, approver, executor, "
                "and independent_verifier roles"
            )
    else:
        errors.append("role_separation must be an object")

    computed_hash = compute_policy_hash(data)
    supplied_hash = data.get("policy_hash")
    if supplied_hash is not None and supplied_hash != computed_hash:
        errors.append("supplied policy_hash does not match envelope contents")

    return {
        "valid": not errors,
        "file": path.name,
        "envelope_id": data.get("envelope_id"),
        "policy_hash": computed_hash,
        "schema_validated": schema_validated,
        "blocking_dimensions": blocking_dimensions,
        "errors": errors,
    }


def evaluate_request_files(
    *,
    envelope_path: Path,
    request_path: Path,
    approval_path: Path | None = None,
    ledger_path: Path | None = None,
    kill_switch_path: Path | None = None,
    freeze_path: Path | None = None,
    allow_approved_https: bool = False,
    schema_path: Path | None = None,
) -> dict[str, Any]:
    """Validate an envelope file, evaluate a request JSON file, and optionally persist ledger."""
    env_check = validate_envelope_file(envelope_path, schema_path=schema_path)
    if not env_check["valid"]:
        return {
            "decision": "DENY",
            "reason": "ENVELOPE_VALIDATION_FAILED",
            "errors": env_check["errors"],
        }

    env_data = json.loads(envelope_path.read_text(encoding="utf-8"))
    envelope = PolicyEnvelope.from_dict(env_data)

    req_data = json.loads(request_path.read_text(encoding="utf-8"))
    if not isinstance(req_data, dict):
        raise ValueError("Request file root must be a JSON object")

    approval_override: dict[str, Any] | None = None
    if approval_path is not None:
        loaded_app = json.loads(approval_path.read_text(encoding="utf-8"))
        if not isinstance(loaded_app, dict):
            raise ValueError("Approval file root must be a JSON object")
        approval_override = loaded_app

    request = ActionRequest.from_dict(req_data, approval_override=approval_override)
    prior_entries = load_ledger_file(ledger_path) if ledger_path is not None else []
    evaluator = FailClosedAllowanceEvaluator(
        kill_switch_path=kill_switch_path,
        freeze_path=freeze_path,
        loopback_only=not allow_approved_https,
        initial_ledger=prior_entries,
    )
    outcome = evaluator.evaluate(envelope, request)
    if ledger_path is not None:
        evaluator.write_ledger(ledger_path)
    return outcome


def main(argv: list[str] | None = None) -> int:
    raw_args = list(sys.argv[1:] if argv is None else argv)

    if raw_args and raw_args[0] == "validate-envelope":
        vp = argparse.ArgumentParser(
            prog="eft-policy-kit validate-envelope",
            description="Validate an allowance envelope JSON file.",
        )
        vp.add_argument("path", type=Path, help="Path to envelope JSON file.")
        vp.add_argument("--schema", type=Path, default=None, help="Optional JSON schema path.")
        vp.add_argument("--json", action="store_true", help="Print JSON output.")
        vargs = vp.parse_args(raw_args[1:])
        res = validate_envelope_file(vargs.path, schema_path=vargs.schema)
        if vargs.json:
            print(json.dumps(res, indent=2, sort_keys=True))
        else:
            status = "VALID" if res["valid"] else "INVALID"
            print(
                f"{res['file']}: {status} "
                f"(schema_validated={res['schema_validated']}, "
                f"policy_hash={res['policy_hash']}, "
                f"blocking_dimensions={res['blocking_dimensions']})"
            )
            for err in res["errors"]:
                print(f"  - {err}")
        return 0 if res["valid"] else 1

    if raw_args and raw_args[0] == "evaluate-request":
        ep = argparse.ArgumentParser(
            prog="eft-policy-kit evaluate-request",
            description="Evaluate an ActionRequest JSON file against a PolicyEnvelope.",
        )
        ep.add_argument("--envelope", type=Path, required=True, help="Envelope JSON file.")
        ep.add_argument("--request", type=Path, required=True, help="ActionRequest JSON file.")
        ep.add_argument("--approval", type=Path, default=None, help="Optional approval JSON file.")
        ep.add_argument("--ledger", type=Path, default=None, help="Optional JSONL ledger file.")
        ep.add_argument("--kill-switch", type=Path, default=None, help="Optional kill-switch path.")
        ep.add_argument("--freeze", type=Path, default=None, help="Optional freeze artifact path.")
        ep.add_argument("--schema", type=Path, default=None, help="Optional JSON schema path.")
        ep.add_argument(
            "--allow-approved-https",
            action="store_true",
            help="Permit allowlisted https:// destinations for APPROVED_INTERNAL envelopes.",
        )
        ep.add_argument("--json", action="store_true", help="Print JSON output.")
        eargs = ep.parse_args(raw_args[1:])
        try:
            outcome = evaluate_request_files(
                envelope_path=eargs.envelope,
                request_path=eargs.request,
                approval_path=eargs.approval,
                ledger_path=eargs.ledger,
                kill_switch_path=eargs.kill_switch,
                freeze_path=eargs.freeze,
                allow_approved_https=eargs.allow_approved_https,
                schema_path=eargs.schema,
            )
        except Exception as exc:  # noqa: BLE001
            outcome = {"decision": "DENY", "reason": "EVALUATION_ERROR", "detail": str(exc)}
        if eargs.json:
            print(json.dumps(outcome, indent=2, sort_keys=True))
        else:
            print(f"decision={outcome['decision']} reason={outcome['reason']}")
        return 0 if outcome.get("decision") == "ALLOW" else 1

    if raw_args and raw_args[0] == "verify-ledger":
        lp = argparse.ArgumentParser(
            prog="eft-policy-kit verify-ledger",
            description="Verify hash-chain integrity of a JSONL audit ledger.",
        )
        lp.add_argument("path", type=Path, help="Path to JSONL ledger file.")
        lp.add_argument("--json", action="store_true", help="Print JSON output.")
        largs = lp.parse_args(raw_args[1:])
        try:
            entries = load_ledger_file(largs.path)
        except Exception as exc:  # noqa: BLE001
            report: dict[str, Any] = {
                "all_verified": False,
                "entries": 0,
                "error": str(exc),
            }
            if largs.json:
                print(json.dumps(report, indent=2, sort_keys=True))
            else:
                print(f"verify-ledger FAILED: {exc}", file=sys.stderr)
            return 1
        checks = validate_ledger_entries(entries)
        all_ok = all(c["integrity"] == "verified" for c in checks)
        report = {
            "all_verified": all_ok,
            "entries": len(entries),
            "head_hash": entries[-1]["entry_hash"] if entries else None,
            "results": checks,
        }
        if largs.json:
            print(json.dumps(report, indent=2, sort_keys=True))
        else:
            print(
                f"verify-ledger {'PASSED' if all_ok else 'FAILED'}: "
                f"{len(entries)} entries (head_hash={report['head_hash']})"
            )
        return 0 if all_ok else 1

    suite_args = raw_args[1:] if (raw_args and raw_args[0] == "run-suite") else raw_args
    parser = argparse.ArgumentParser(
        prog="eft-policy-kit run-suite",
        description="Run synthetic MFT loopback allowance verification suite (T1-T6).",
    )
    parser.add_argument("--receipt", type=Path, default=None, help="Output path for receipt JSON.")
    parser.add_argument("--ledger", type=Path, default=None, help="Output path for JSONL ledger.")
    parser.add_argument("--freeze", type=Path, default=None, help="Output path for freeze JSON.")
    parser.add_argument("--json", action="store_true", help="Print receipt JSON to stdout.")
    args = parser.parse_args(suite_args)

    receipt = run_synthetic_suite(
        receipt_path=args.receipt,
        ledger_path=args.ledger,
        freeze_path=args.freeze,
    )
    if args.json:
        print(json.dumps(receipt, indent=2, sort_keys=True))
    else:
        print(
            f"eft-policy-automation-kit: {receipt['tests_passed']}/{receipt['tests_total']} passed "
            f"(all_passed={receipt['all_passed']}, receipt_hash={receipt['receipt_hash']})"
        )
    return 0 if receipt["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
