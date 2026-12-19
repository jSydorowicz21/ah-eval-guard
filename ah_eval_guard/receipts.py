"""Deterministic SHA-256 Decision Receipts for pre-write AI workflow guards.

Every evaluated record emits a canonical, tamper-evident decision receipt
linking the normalized input payload digest, deterministic policy flags,
escalation owner, and optional hash-chain link to the prior receipt.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from decimal import Decimal
import hashlib
import json
from typing import Any


def _json_default(obj: Any) -> Any:
    if isinstance(obj, Decimal):
        return format(obj, "f")
    raise TypeError(f"Object of type {type(obj).__name__} is not JSON serializable")


def canonical_json(payload: Any) -> str:
    """Serialize any JSON-compatible structure (including Decimal) canonically."""
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        default=_json_default,
    )


def sha256_hex(data: str | bytes) -> str:
    """Compute a lowercase SHA-256 hex digest."""
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True, slots=True)
class DecisionReceipt:
    """Immutable audit receipt produced for every guard evaluation."""

    receipt_id: str
    case_id: str
    domain: str
    decision: str
    erp_write_allowed: bool
    escalation_owner: str
    flags: tuple[str, ...]
    external_id: str
    input_sha256: str
    receipt_sha256: str
    prev_receipt_sha256: str
    evaluated_at_utc: str
    fixture_label: str = "Synthetic benchmark fixture"

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["flags"] = list(self.flags)
        return data


def _receipt_core_payload(
    *,
    case_id: str,
    domain: str,
    decision: str,
    erp_write_allowed: bool,
    escalation_owner: str,
    flags: tuple[str, ...],
    external_id: str,
    input_sha256: str,
    prev_receipt_sha256: str,
    evaluated_at_utc: str,
    fixture_label: str,
) -> dict[str, Any]:
    return {
        "case_id": case_id,
        "domain": domain,
        "decision": decision,
        "erp_write_allowed": erp_write_allowed,
        "escalation_owner": escalation_owner,
        "flags": list(flags),
        "external_id": external_id,
        "input_sha256": input_sha256,
        "prev_receipt_sha256": prev_receipt_sha256,
        "evaluated_at_utc": evaluated_at_utc,
        "fixture_label": fixture_label,
    }


def build_receipt(
    *,
    case_id: str,
    domain: str,
    decision: str,
    erp_write_allowed: bool,
    escalation_owner: str,
    flags: list[str] | tuple[str, ...],
    external_id: str,
    input_payload: Any,
    prev_receipt_sha256: str = "GENESIS",
    evaluated_at_utc: str | None = None,
    fixture_label: str = "Synthetic benchmark fixture",
) -> DecisionReceipt:
    """Create a deterministic SHA-256 DecisionReceipt for an evaluated case."""
    timestamp = evaluated_at_utc or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    normalized_flags = tuple(flags)
    input_digest = sha256_hex(canonical_json(input_payload))
    core = _receipt_core_payload(
        case_id=case_id,
        domain=domain,
        decision=decision,
        erp_write_allowed=erp_write_allowed,
        escalation_owner=escalation_owner,
        flags=normalized_flags,
        external_id=external_id,
        input_sha256=input_digest,
        prev_receipt_sha256=prev_receipt_sha256,
        evaluated_at_utc=timestamp,
        fixture_label=fixture_label,
    )
    receipt_digest = sha256_hex(canonical_json(core))
    receipt_id = f"rcpt_{receipt_digest[:16]}"
    return DecisionReceipt(
        receipt_id=receipt_id,
        case_id=case_id,
        domain=domain,
        decision=decision,
        erp_write_allowed=erp_write_allowed,
        escalation_owner=escalation_owner,
        flags=normalized_flags,
        external_id=external_id,
        input_sha256=input_digest,
        receipt_sha256=receipt_digest,
        prev_receipt_sha256=prev_receipt_sha256,
        evaluated_at_utc=timestamp,
        fixture_label=fixture_label,
    )


def verify_receipt_digest(receipt: DecisionReceipt) -> bool:
    """Recompute and verify a DecisionReceipt's SHA-256 digest and ID."""
    core = _receipt_core_payload(
        case_id=receipt.case_id,
        domain=receipt.domain,
        decision=receipt.decision,
        erp_write_allowed=receipt.erp_write_allowed,
        escalation_owner=receipt.escalation_owner,
        flags=receipt.flags,
        external_id=receipt.external_id,
        input_sha256=receipt.input_sha256,
        prev_receipt_sha256=receipt.prev_receipt_sha256,
        evaluated_at_utc=receipt.evaluated_at_utc,
        fixture_label=receipt.fixture_label,
    )
    expected_digest = sha256_hex(canonical_json(core))
    return (
        receipt.receipt_sha256 == expected_digest
        and receipt.receipt_id == f"rcpt_{expected_digest[:16]}"
    )


def verify_receipt_chain(receipts: list[DecisionReceipt]) -> tuple[bool, str]:
    """Verify every digest and prev_receipt_sha256 link across a receipt sequence."""
    expected_prev = "GENESIS"
    for index, receipt in enumerate(receipts):
        if not verify_receipt_digest(receipt):
            return False, f"Receipt #{index} ({receipt.receipt_id}) failed SHA-256 digest check."
        if receipt.prev_receipt_sha256 != expected_prev:
            return (
                False,
                f"Receipt #{index} ({receipt.receipt_id}) broke chain link "
                f"(expected prev={expected_prev[:12]}, got={receipt.prev_receipt_sha256[:12]}).",
            )
        expected_prev = receipt.receipt_sha256
    return True, f"Verified {len(receipts)} chained SHA-256 receipts."
