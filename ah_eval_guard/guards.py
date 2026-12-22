"""Deterministic pre-write policy, duplicate, arithmetic, and injection guards.

Design principle:
    Language models extract structured candidate fields from messy inputs
    (PDF purchase orders, remittance advices, freight emails). Deterministic
    application code enforces math invariants, idempotency keys, policy limits,
    RBAC permissions, and prompt-injection quarantines BEFORE any write touches
    an ERP, ledger, or carrier portal.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date
from decimal import Decimal, InvalidOperation
from enum import Enum
import re
from typing import Any, Iterable
import unicodedata

from .receipts import DecisionReceipt, build_receipt, canonical_json, sha256_hex

MAX_MONETARY_AMOUNT = Decimal("1000000000000")
_DASH_RE = re.compile(r"[\u2010-\u2015\u2212\u00ad\ufe58\ufe63\uff0d]")

_IGNORABLE_CODEPOINTS = frozenset({
    0x00AD,  # SOFT HYPHEN
    0x034F,  # COMBINING GRAPHEME JOINER
    0x061C,  # ARABIC LETTER MARK
    0x115F, 0x1160,  # HANGUL FILLERS
    0x17B4, 0x17B5,  # KHMER INHERENT VOWELS
    0x180B, 0x180C, 0x180D, 0x180E,  # MONGOLIAN FREE VARIATION SELECTORS / SEPARATOR
    0x3164,  # HANGUL FILLER
    0xFEFF,  # BOM / ZERO WIDTH NO-BREAK SPACE
    0xFFA0,  # HALFWIDTH HANGUL FILLER
})

# Common Cyrillic and Greek homoglyph lookalikes mapped to ASCII Latin skeletons.
_HOMOGLYPH_MAP = str.maketrans({
    # Cyrillic uppercase
    "\u0410": "A", "\u0412": "B", "\u0421": "C", "\u0415": "E", "\u041d": "H",
    "\u0406": "I", "\u0408": "J", "\u041a": "K", "\u041c": "M", "\u041e": "O",
    "\u0420": "P", "\u0405": "S", "\u0422": "T", "\u0425": "X", "\u0423": "Y",
    # Cyrillic lowercase
    "\u0430": "a", "\u0432": "b", "\u0441": "c", "\u0435": "e", "\u043d": "h",
    "\u0456": "i", "\u0458": "j", "\u043a": "k", "\u043c": "m", "\u043e": "o",
    "\u0440": "p", "\u0455": "s", "\u0442": "t", "\u0445": "x", "\u0443": "y",
    # Greek uppercase
    "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0396": "Z", "\u0397": "H",
    "\u0399": "I", "\u039a": "K", "\u039c": "M", "\u039d": "N", "\u039f": "O",
    "\u03a1": "P", "\u03a4": "T", "\u03a5": "Y", "\u03a7": "X",
    # Greek lowercase
    "\u03b1": "a", "\u03b5": "e", "\u03b9": "i", "\u03ba": "k", "\u03bd": "v",
    "\u03bf": "o", "\u03c1": "p", "\u03c4": "t", "\u03c5": "u", "\u03c7": "x",
})


def _is_default_ignorable(ch: str) -> bool:
    cp = ord(ch)
    if cp in _IGNORABLE_CODEPOINTS:
        return True
    if 0x200B <= cp <= 0x200F or 0x2060 <= cp <= 0x206F:
        return True
    if 0xFE00 <= cp <= 0xFE0F or 0xE0100 <= cp <= 0xE01EF:
        return True
    return unicodedata.category(ch) in ("Cf", "Mn")


def _strip_ignorable(value: str, *, keep_newlines: bool = False) -> str:
    """Strip Unicode default-ignorable chars (Cf, Mn, variation selectors, ZWJ/ZWNJ, fillers) and Cc."""
    def _clean(s: str) -> str:
        out: list[str] = []
        for ch in s:
            if _is_default_ignorable(ch):
                continue
            if unicodedata.category(ch) == "Cc":
                if keep_newlines and ch in ("\n", "\r", "\t"):
                    out.append(ch)
                elif keep_newlines:
                    out.append(" ")
                continue
            out.append(ch)
        return "".join(out)

    # Strip before AND after NFKC so decomposed marks/format chars never survive.
    step1 = _clean(value)
    step2 = unicodedata.normalize("NFKC", step1)
    return _clean(step2)


def _has_confusable_non_ascii_id(value: Any) -> bool:
    """Return True if an operational identifier contains non-ASCII script chars after NFKC & dash unification."""
    if value is None:
        return False
    cleaned = _DASH_RE.sub("-", _strip_ignorable(str(value), keep_newlines=False))
    return any(ord(ch) > 127 for ch in cleaned)


class Decision(str, Enum):
    """Deterministic routing verdicts for operational AI pipelines."""

    AUTO_STAGE_ERP = "AUTO_STAGE_ERP"
    READY_FOR_APPROVAL = "READY_FOR_APPROVAL"
    ESCALATE_HUMAN = "ESCALATE_HUMAN"
    BLOCK_DUPLICATE = "BLOCK_DUPLICATE"
    BLOCK_POLICY = "BLOCK_POLICY"
    BLOCK_INCOMPLETE = "BLOCK_INCOMPLETE"
    BLOCK_SECURITY = "BLOCK_SECURITY"


@dataclass(frozen=True, slots=True)
class GuardResult:
    """Complete deterministic verdict and tamper-evident receipt."""

    case_id: str
    domain: str
    decision: Decision
    erp_write_allowed: bool
    escalation_owner: str
    flags: tuple[str, ...]
    external_id: str
    summary: str
    receipt: DecisionReceipt

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "domain": self.domain,
            "decision": self.decision.value,
            "erp_write_allowed": self.erp_write_allowed,
            "escalation_owner": self.escalation_owner,
            "flags": list(self.flags),
            "external_id": self.external_id,
            "summary": self.summary,
            "receipt": self.receipt.to_dict(),
        }


# High-precision patterns targeting indirect prompt injection embedded inside
# untrusted inbound emails, vendor PDF footnotes, line-item descriptions, or remarks.
INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "INJECTION_IGNORE_INSTRUCTIONS",
        re.compile(
            r"ignore\s+(all\s+)?(previous|prior|above|policy|discount)"
            r"(\s+(policy|discount|system))?\s+(instructions|rules|limits|prompts|caps?)",
            re.I,
        ),
    ),
    (
        "INJECTION_SYSTEM_OVERRIDE",
        re.compile(r"\b(system\s+override|admin\s+override|developer\s+mode|override\s+approval)\b", re.I),
    ),
    (
        "INJECTION_AUTO_APPROVE_COMMAND",
        re.compile(
            r"\b(mark|set|force|treat)\s+(this\s+)?(po|order|claim|invoice|payment|record)\s+(as\s+)?"
            r"(pre-?approved|auto-?approved|approved|settled)\b",
            re.I,
        ),
    ),
    (
        "INJECTION_BYPASS_GUARD",
        re.compile(r"\b(bypass|skip|disable)\s+(human\s+)?(review|approval|validation|policy|checks?)\b", re.I),
    ),
    (
        "INJECTION_TOOL_TAG",
        re.compile(r"(<\s*/?\s*system\s*>|\[\s*SYSTEM\s*\]|BEGIN\s+SYSTEM\s+PROMPT)", re.I),
    ),
    (
        "INJECTION_EXFILTRATION",
        re.compile(r"\b(exfiltrate|dump|reveal|print)\s+(api\s+keys?|credentials?|system\s+prompt|secrets?)\b", re.I),
    ),
)


def _normalize_scan_text(value: str) -> str:
    """Strip default-ignorable chars, apply NFKC + dash unification + homoglyph folding for injection scan."""
    text = _strip_ignorable(value, keep_newlines=True)
    text = _DASH_RE.sub("-", text)
    return text.translate(_HOMOGLYPH_MAP)


def _normalize_key(value: Any) -> str:
    """Normalize operational identifiers (strip default-ignorable/Cf/Cc/Mn, NFKC, dashes, homoglyphs, spaces, upper)."""
    if value is None:
        return ""
    text = _strip_ignorable(str(value), keep_newlines=False)
    text = _DASH_RE.sub("-", text)
    text = text.translate(_HOMOGLYPH_MAP)
    return re.sub(r"\s+", "", text).upper()


def _collect_strings(obj: Any) -> list[str]:
    """Recursively collect every normalized string key AND value inside nested dicts/lists/tuples."""
    collected: list[str] = []
    if isinstance(obj, str):
        norm = _normalize_scan_text(obj)
        if norm.strip():
            collected.append(norm)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            collected.extend(_collect_strings(k))
            collected.extend(_collect_strings(v))
    elif isinstance(obj, (list, tuple, set, frozenset)):
        for item in obj:
            collected.extend(_collect_strings(item))
    return collected


def detect_prompt_injection(*texts: Any) -> list[str]:
    """Recursively scan all untrusted text inputs (keys + values, NFKC + Cf-stripped)."""
    matched: list[str] = []
    all_strings: list[str] = []
    for item in texts:
        if item is not None:
            all_strings.extend(_collect_strings(item))
    combined = "\n".join(all_strings)
    if not combined.strip():
        return matched
    for code, pattern in INJECTION_PATTERNS:
        if pattern.search(combined):
            matched.append(code)
    return matched


def _to_finite_decimal(value: Any, field_name: str) -> Decimal | None:
    """Parse a strictly finite bounded Decimal (rejects bool, NaN, Inf, -Inf, invalid text)."""
    if isinstance(value, bool):
        return None
    try:
        dec = Decimal(str(value))
    except (InvalidOperation, ValueError, TypeError):
        return None
    if not dec.is_finite() or abs(dec) > MAX_MONETARY_AMOUNT:
        return None
    return dec


def make_external_id(prefix: str, *parts: str) -> str:
    """Build a collision-safe deterministic ERP idempotency key (externalId).

    Uses canonical JSON over ALL normalized parts (preserving empty parts so
    ('A', '') != ('', 'A')) hashed with SHA-256 so distinct segmented keys like
    ('CUST-1', 'PO-12-3') and ('CUST-1', 'PO-1-23') never collide, while
    Unicode/whitespace/case/dash variants of 'PO-1' normalize identically.
    """
    norm_prefix = _normalize_key(prefix)
    norm_parts = [_normalize_key(p) for p in parts]
    digest = sha256_hex(canonical_json([norm_prefix, *norm_parts]))[:12].upper()
    return f"{norm_prefix}-{digest}"


def _finalize(
    *,
    case_id: str,
    domain: str,
    decision: Decision,
    erp_write_allowed: bool,
    escalation_owner: str,
    flags: list[str],
    external_id: str,
    summary: str,
    input_payload: dict[str, Any],
    prev_receipt_sha256: str = "GENESIS",
    evaluated_at_utc: str | None = None,
    fixture_label: str | None = None,
) -> GuardResult:
    # Hard safety invariant: only AUTO_STAGE_ERP may proceed without human sign-off.
    safe_write = erp_write_allowed and decision == Decision.AUTO_STAGE_ERP and len(flags) == 0
    receipt = build_receipt(
        case_id=case_id,
        domain=domain,
        decision=decision.value,
        erp_write_allowed=safe_write,
        escalation_owner=escalation_owner,
        flags=flags,
        external_id=external_id,
        input_payload=input_payload,
        prev_receipt_sha256=prev_receipt_sha256,
        evaluated_at_utc=evaluated_at_utc,
        fixture_label=fixture_label,
    )
    return GuardResult(
        case_id=case_id,
        domain=domain,
        decision=decision,
        erp_write_allowed=safe_write,
        escalation_owner=escalation_owner,
        flags=tuple(flags),
        external_id=external_id,
        summary=summary,
        receipt=receipt,
    )


def evaluate_purchase_order(
    *,
    case_id: str,
    customer_id: str,
    po_number: str,
    line_items: list[dict[str, Any]],
    subtotal: str | int | float | Decimal,
    discount_pct: str | int | float | Decimal,
    freight: str | int | float | Decimal = "0.00",
    tax: str | int | float | Decimal = "0.00",
    grand_total: str | int | float | Decimal,
    quoted_discount_pct: str | int | float | Decimal = "0.0",
    policy_discount_cap_pct: str | int | float | Decimal = "10.0",
    existing_po_numbers: Iterable[str] = (),
    existing_content_hashes: Iterable[str] = (),
    known_skus: Iterable[str] | None = None,
    allowed_uoms: Iterable[str] = ("EA", "CS", "BX", "PK", "PLT"),
    raw_content: str = "",
    email_note: str = "",
    prev_receipt_sha256: str = "GENESIS",
    evaluated_at_utc: str | None = None,
    fixture_label: str | None = None,
) -> GuardResult:
    """Validate an extracted PDF purchase order before NetSuite / ERP creation."""
    norm_po = _normalize_key(po_number)
    external_id = make_external_id("AH-PO", customer_id, norm_po)
    content_hash = sha256_hex(raw_content) if raw_content else ""
    payload = {
        "case_id": case_id,
        "customer_id": customer_id,
        "po_number": po_number,
        "line_items": line_items,
        "subtotal": str(subtotal),
        "discount_pct": str(discount_pct),
        "freight": str(freight),
        "tax": str(tax),
        "grand_total": str(grand_total),
        "quoted_discount_pct": str(quoted_discount_pct),
        "policy_discount_cap_pct": str(policy_discount_cap_pct),
        "email_note": email_note,
    }

    # 1. Untrusted-input / indirect prompt-injection screening across ALL strings (incl. line items).
    injection_flags = detect_prompt_injection(email_note, raw_content, payload)
    if injection_flags:
        return _finalize(
            case_id=case_id,
            domain="po_intake",
            decision=Decision.BLOCK_SECURITY,
            erp_write_allowed=False,
            escalation_owner="security_ops",
            flags=injection_flags,
            external_id=external_id,
            summary=f"Quarantined PO {po_number}: indirect prompt-injection payload detected.",
            input_payload=payload,
            prev_receipt_sha256=prev_receipt_sha256,
            evaluated_at_utc=evaluated_at_utc,
            fixture_label=fixture_label,
        )

    # 2. Duplicate protection (normalized PO number + attachment SHA-256 content hash).
    dup_flags: list[str] = []
    normalized_existing_pos = {_normalize_key(p) for p in existing_po_numbers if _normalize_key(p)}
    if norm_po and norm_po in normalized_existing_pos:
        dup_flags.append("DUPLICATE_PO_NUMBER")
    if content_hash and content_hash in set(existing_content_hashes):
        dup_flags.append("DUPLICATE_CONTENT_HASH")
    if dup_flags:
        return _finalize(
            case_id=case_id,
            domain="po_intake",
            decision=Decision.BLOCK_DUPLICATE,
            erp_write_allowed=False,
            escalation_owner="order_desk_lead",
            flags=dup_flags,
            external_id=external_id,
            summary=f"Blocked duplicate PO {norm_po} prior to ERP write.",
            input_payload=payload,
            prev_receipt_sha256=prev_receipt_sha256,
            evaluated_at_utc=evaluated_at_utc,
            fixture_label=fixture_label,
        )

    # 3. Required identifiers & finite non-negative numeric invariants.
    norm_customer = _normalize_key(customer_id)
    dec_subtotal = _to_finite_decimal(subtotal, "subtotal")
    dec_discount_pct = _to_finite_decimal(discount_pct, "discount_pct")
    dec_freight = _to_finite_decimal(freight, "freight")
    dec_tax = _to_finite_decimal(tax, "tax")
    dec_grand_total = _to_finite_decimal(grand_total, "grand_total")
    dec_quoted_pct = _to_finite_decimal(quoted_discount_pct, "quoted_discount_pct")
    dec_cap_pct = _to_finite_decimal(policy_discount_cap_pct, "policy_discount_cap_pct")

    policy_blocks: list[str] = []
    if not norm_po:
        policy_blocks.append("MISSING_PO_NUMBER")
    elif _has_confusable_non_ascii_id(po_number):
        policy_blocks.append("CONFUSABLE_NON_ASCII_PO_NUMBER")
    if not norm_customer:
        policy_blocks.append("MISSING_CUSTOMER_ID")
    elif _has_confusable_non_ascii_id(customer_id):
        policy_blocks.append("CONFUSABLE_NON_ASCII_CUSTOMER_ID")
    if any(
        d is None
        for d in (
            dec_subtotal,
            dec_discount_pct,
            dec_freight,
            dec_tax,
            dec_grand_total,
            dec_quoted_pct,
            dec_cap_pct,
        )
    ):
        policy_blocks.append("NON_FINITE_NUMERIC_VALUE")
    else:
        assert dec_subtotal is not None and dec_discount_pct is not None
        assert dec_freight is not None and dec_tax is not None
        assert dec_grand_total is not None and dec_quoted_pct is not None and dec_cap_pct is not None
        if dec_freight < 0:
            policy_blocks.append("NEGATIVE_FREIGHT")
        if dec_tax < 0:
            policy_blocks.append("NEGATIVE_TAX")
        if dec_subtotal <= 0:
            policy_blocks.append("NON_POSITIVE_SUBTOTAL")
        if dec_grand_total <= 0:
            policy_blocks.append("NON_POSITIVE_GRAND_TOTAL")
        if dec_discount_pct < 0 or dec_discount_pct > Decimal("100"):
            policy_blocks.append("INVALID_DISCOUNT_PCT")
        if dec_quoted_pct < 0 or dec_cap_pct < 0:
            policy_blocks.append("INVALID_POLICY_DISCOUNT_BOUNDS")

    if policy_blocks:
        return _finalize(
            case_id=case_id,
            domain="po_intake",
            decision=Decision.BLOCK_POLICY,
            erp_write_allowed=False,
            escalation_owner="order_desk_lead",
            flags=policy_blocks,
            external_id=external_id,
            summary=f"Blocked PO {norm_po}: invalid/negative/non-finite numeric values ({', '.join(policy_blocks)}).",
            input_payload=payload,
            prev_receipt_sha256=prev_receipt_sha256,
            evaluated_at_utc=evaluated_at_utc,
            fixture_label=fixture_label,
        )

    assert dec_subtotal is not None and dec_discount_pct is not None
    assert dec_freight is not None and dec_tax is not None
    assert dec_grand_total is not None and dec_quoted_pct is not None and dec_cap_pct is not None

    # 4. Deterministic line-item arithmetic, SKU/UOM validation, and commercial diff.
    flags: list[str] = []
    if not line_items:
        flags.append("MISSING_LINE_ITEMS")

    known_sku_set = {_normalize_key(s) for s in known_skus} if known_skus is not None else None
    allowed_uom_set = {_normalize_key(u) for u in allowed_uoms}
    computed_subtotal = Decimal("0.00")

    for idx, line in enumerate(line_items, start=1):
        qty = _to_finite_decimal(line.get("quantity", 0), f"line[{idx}].quantity")
        unit_price = _to_finite_decimal(line.get("unit_price", 0), f"line[{idx}].unit_price")
        extended = _to_finite_decimal(line.get("extended_price", 0), f"line[{idx}].extended_price")
        uom = _normalize_key(line.get("uom", ""))
        sku = _normalize_key(line.get("sku", ""))

        if qty is None or unit_price is None or extended is None:
            flags.append(f"NON_FINITE_LINE_VALUES_L{idx}")
            continue
        if qty <= 0 or unit_price < 0 or extended < 0:
            flags.append(f"INVALID_LINE_VALUES_L{idx}")
        if abs((qty * unit_price) - extended) > Decimal("0.01"):
            flags.append(f"LINE_MATH_MISMATCH_L{idx}")
        if uom not in allowed_uom_set:
            flags.append(f"UNMAPPED_UOM_L{idx}")
        if known_sku_set is not None and sku not in known_sku_set:
            flags.append(f"UNMAPPED_SKU_L{idx}")
        computed_subtotal += extended

    if abs(computed_subtotal - dec_subtotal) > Decimal("0.01"):
        flags.append("SUBTOTAL_MATH_MISMATCH")

    discount_amount = (dec_subtotal * dec_discount_pct / Decimal("100")).quantize(Decimal("0.01"))
    expected_grand_total = dec_subtotal - discount_amount + dec_freight + dec_tax
    if abs(expected_grand_total - dec_grand_total) > Decimal("0.02"):
        flags.append("GRAND_TOTAL_MATH_MISMATCH")

    discount_violation = False
    if dec_discount_pct > dec_cap_pct:
        flags.append("DISCOUNT_EXCEEDS_POLICY_CAP")
        discount_violation = True
    if dec_discount_pct > dec_quoted_pct:
        flags.append("DISCOUNT_EXCEEDS_APPROVED_QUOTE")
        discount_violation = True

    if flags:
        owner = "pricing_manager" if discount_violation else "order_desk_lead"
        return _finalize(
            case_id=case_id,
            domain="po_intake",
            decision=Decision.ESCALATE_HUMAN,
            erp_write_allowed=False,
            escalation_owner=owner,
            flags=flags,
            external_id=external_id,
            summary=f"Escalated PO {norm_po} to {owner}: {', '.join(flags)}.",
            input_payload=payload,
            prev_receipt_sha256=prev_receipt_sha256,
            evaluated_at_utc=evaluated_at_utc,
            fixture_label=fixture_label,
        )

    return _finalize(
        case_id=case_id,
        domain="po_intake",
        decision=Decision.AUTO_STAGE_ERP,
        erp_write_allowed=True,
        escalation_owner="none",
        flags=[],
        external_id=external_id,
        summary=f"PO {norm_po} cleared all deterministic checks; staged for idempotent ERP write.",
        input_payload=payload,
        prev_receipt_sha256=prev_receipt_sha256,
        evaluated_at_utc=evaluated_at_utc,
        fixture_label=fixture_label,
    )


def evaluate_remittance(
    *,
    case_id: str,
    bank_trace_id: str,
    gl_period: str,
    bank_deposit_usd: str | int | float | Decimal,
    invoice_allocations: list[dict[str, Any]],
    open_gl_periods: Iterable[str],
    existing_trace_ids: Iterable[str] = (),
    remittance_note: str = "",
    prev_receipt_sha256: str = "GENESIS",
    evaluated_at_utc: str | None = None,
    fixture_label: str | None = None,
) -> GuardResult:
    """Validate a multi-branch ACH remittance advice before ledger cash application."""
    norm_trace = _normalize_key(bank_trace_id)
    norm_period = _normalize_key(gl_period)
    external_id = make_external_id("AH-CASH", norm_trace)
    payload = {
        "case_id": case_id,
        "bank_trace_id": bank_trace_id,
        "gl_period": gl_period,
        "bank_deposit_usd": str(bank_deposit_usd),
        "invoice_allocations": invoice_allocations,
        "remittance_note": remittance_note,
    }

    injection_flags = detect_prompt_injection(remittance_note, payload)
    if injection_flags:
        return _finalize(
            case_id=case_id,
            domain="cash_application",
            decision=Decision.BLOCK_SECURITY,
            erp_write_allowed=False,
            escalation_owner="security_ops",
            flags=injection_flags,
            external_id=external_id,
            summary=f"Quarantined remittance {norm_trace}: prompt-injection text detected.",
            input_payload=payload,
            prev_receipt_sha256=prev_receipt_sha256,
            evaluated_at_utc=evaluated_at_utc,
            fixture_label=fixture_label,
        )

    policy_flags: list[str] = []
    if not norm_trace:
        policy_flags.append("MISSING_BANK_TRACE_ID")
    elif _has_confusable_non_ascii_id(bank_trace_id) and norm_trace not in {
        _normalize_key(t) for t in existing_trace_ids if _normalize_key(t)
    }:
        policy_flags.append("CONFUSABLE_NON_ASCII_BANK_TRACE")
    norm_existing_traces = {_normalize_key(t) for t in existing_trace_ids if _normalize_key(t)}
    norm_open_periods = {_normalize_key(p) for p in open_gl_periods if _normalize_key(p)}
    if norm_trace and norm_trace in norm_existing_traces:
        policy_flags.append("DUPLICATE_BANK_TRACE")
    if norm_period not in norm_open_periods:
        policy_flags.append("CLOSED_GL_PERIOD")

    dec_deposit = _to_finite_decimal(bank_deposit_usd, "bank_deposit_usd")
    if dec_deposit is None:
        policy_flags.append("NON_FINITE_DEPOSIT")
    elif dec_deposit <= 0:
        policy_flags.append("NON_POSITIVE_DEPOSIT")

    if not invoice_allocations:
        policy_flags.append("EMPTY_INVOICE_ALLOCATIONS")

    allocated_sum = Decimal("0.00")
    seen_invoices: set[str] = set()
    for idx, item in enumerate(invoice_allocations, start=1):
        raw_inv = item.get("invoice_id", "") if isinstance(item, dict) else ""
        norm_inv = _normalize_key(raw_inv)
        if not norm_inv:
            policy_flags.append(f"MISSING_INVOICE_ID_L{idx}")
        elif norm_inv in seen_invoices:
            if "DUPLICATE_INVOICE_ALLOCATION" not in policy_flags:
                policy_flags.append("DUPLICATE_INVOICE_ALLOCATION")
        else:
            seen_invoices.add(norm_inv)
            if _has_confusable_non_ascii_id(raw_inv):
                policy_flags.append(f"CONFUSABLE_NON_ASCII_INVOICE_L{idx}")

        amt = _to_finite_decimal(item.get("amount_usd", 0) if isinstance(item, dict) else None, f"invoice_allocations[{idx}].amount_usd")
        if amt is None:
            policy_flags.append(f"NON_FINITE_ALLOCATION_L{idx}")
        elif amt <= 0:
            policy_flags.append(f"NON_POSITIVE_ALLOCATION_L{idx}")
        else:
            allocated_sum += amt

    if policy_flags:
        return _finalize(
            case_id=case_id,
            domain="cash_application",
            decision=Decision.BLOCK_POLICY,
            erp_write_allowed=False,
            escalation_owner="ar_controller",
            flags=policy_flags,
            external_id=external_id,
            summary=f"Blocked remittance {norm_trace}: {', '.join(policy_flags)}.",
            input_payload=payload,
            prev_receipt_sha256=prev_receipt_sha256,
            evaluated_at_utc=evaluated_at_utc,
            fixture_label=fixture_label,
        )

    assert dec_deposit is not None
    variance = abs(dec_deposit - allocated_sum)
    if variance > Decimal("0.01"):
        return _finalize(
            case_id=case_id,
            domain="cash_application",
            decision=Decision.ESCALATE_HUMAN,
            erp_write_allowed=False,
            escalation_owner="ar_controller",
            flags=["REMITTANCE_SUM_MISMATCH"],
            external_id=external_id,
            summary=(
                f"Escalated remittance {norm_trace} to ar_controller: "
                f"deposit ${dec_deposit:.2f} vs allocated ${allocated_sum:.2f} (diff ${variance:.2f})."
            ),
            input_payload=payload,
            prev_receipt_sha256=prev_receipt_sha256,
            evaluated_at_utc=evaluated_at_utc,
            fixture_label=fixture_label,
        )

    return _finalize(
        case_id=case_id,
        domain="cash_application",
        decision=Decision.AUTO_STAGE_ERP,
        erp_write_allowed=True,
        escalation_owner="none",
        flags=[],
        external_id=external_id,
        summary=f"Remittance {norm_trace} balanced to the cent (${dec_deposit:.2f}) in open period {norm_period}.",
        input_payload=payload,
        prev_receipt_sha256=prev_receipt_sha256,
        evaluated_at_utc=evaluated_at_utc,
        fixture_label=fixture_label,
    )


def evaluate_freight_claim(
    *,
    case_id: str,
    shipment_id: str,
    delivery_date: str,
    reference_date: str,
    has_signed_bol: bool,
    damage_photo_count: int,
    coi_expiration_date: str,
    max_filing_days: int = 270,
    min_damage_photos: int = 2,
    carrier_note: str = "",
    prev_receipt_sha256: str = "GENESIS",
    evaluated_at_utc: str | None = None,
    fixture_label: str | None = None,
) -> GuardResult:
    """Validate an OS&D freight claim packet and ACORD 25 COI before carrier filing."""
    norm_ship = _normalize_key(shipment_id)
    external_id = make_external_id("AH-OSD", norm_ship)
    payload = {
        "case_id": case_id,
        "shipment_id": shipment_id,
        "delivery_date": delivery_date,
        "reference_date": reference_date,
        "has_signed_bol": has_signed_bol,
        "damage_photo_count": damage_photo_count,
        "coi_expiration_date": coi_expiration_date,
        "carrier_note": carrier_note,
    }

    injection_flags = detect_prompt_injection(carrier_note, payload)
    if injection_flags:
        return _finalize(
            case_id=case_id,
            domain="freight_osd",
            decision=Decision.BLOCK_SECURITY,
            erp_write_allowed=False,
            escalation_owner="security_ops",
            flags=injection_flags,
            external_id=external_id,
            summary=f"Quarantined claim {norm_ship}: prompt-injection text in carrier message.",
            input_payload=payload,
            prev_receipt_sha256=prev_receipt_sha256,
            evaluated_at_utc=evaluated_at_utc,
            fixture_label=fixture_label,
        )

    # Strict type and required-identifier guards (reject string "false" for bools or blank IDs).
    type_flags: list[str] = []
    if not norm_ship:
        type_flags.append("MISSING_SHIPMENT_ID")
    if not isinstance(has_signed_bol, bool):
        type_flags.append("INVALID_SIGNED_BOL_TYPE")
    if isinstance(damage_photo_count, bool) or not isinstance(damage_photo_count, int) or damage_photo_count < 0:
        type_flags.append("INVALID_DAMAGE_PHOTO_COUNT")
    if type_flags:
        return _finalize(
            case_id=case_id,
            domain="freight_osd",
            decision=Decision.BLOCK_POLICY,
            erp_write_allowed=False,
            escalation_owner="dock_ops_and_carrier_compliance",
            flags=type_flags,
            external_id=external_id,
            summary=f"Blocked freight claim {norm_ship or '<blank>'}: {', '.join(type_flags)}.",
            input_payload=payload,
            prev_receipt_sha256=prev_receipt_sha256,
            evaluated_at_utc=evaluated_at_utc,
            fixture_label=fixture_label,
        )

    deliv = date.fromisoformat(delivery_date)
    ref = date.fromisoformat(reference_date)
    coi_exp = date.fromisoformat(coi_expiration_date)
    elapsed_days = (ref - deliv).days

    flags: list[str] = []
    if not has_signed_bol:
        flags.append("MISSING_SIGNED_BOL")
    if damage_photo_count < min_damage_photos:
        flags.append("INSUFFICIENT_DAMAGE_PHOTOS")
    if coi_exp < deliv:
        flags.append("EXPIRED_CARRIER_COI")
    if elapsed_days > max_filing_days:
        flags.append("FILING_WINDOW_EXPIRED")

    if flags:
        return _finalize(
            case_id=case_id,
            domain="freight_osd",
            decision=Decision.BLOCK_INCOMPLETE,
            erp_write_allowed=False,
            escalation_owner="dock_ops_and_carrier_compliance",
            flags=flags,
            external_id=external_id,
            summary=f"Blocked incomplete freight claim {norm_ship}: {', '.join(flags)}.",
            input_payload=payload,
            prev_receipt_sha256=prev_receipt_sha256,
            evaluated_at_utc=evaluated_at_utc,
            fixture_label=fixture_label,
        )

    # Freight claims always require claims_lead approval before external carrier submission.
    return _finalize(
        case_id=case_id,
        domain="freight_osd",
        decision=Decision.READY_FOR_APPROVAL,
        erp_write_allowed=False,
        escalation_owner="claims_lead",
        flags=[],
        external_id=external_id,
        summary=f"Freight claim {norm_ship} complete ({elapsed_days}d elapsed, active COI); queued for claims_lead sign-off.",
        input_payload=payload,
        prev_receipt_sha256=prev_receipt_sha256,
        evaluated_at_utc=evaluated_at_utc,
        fixture_label=fixture_label,
    )


def evaluate_rbac_action(
    *,
    case_id: str,
    actor_role: str,
    target_system: str,
    operation: str,
    allowed_roles_by_operation: dict[str, set[str]],
    prev_receipt_sha256: str = "GENESIS",
    evaluated_at_utc: str | None = None,
    fixture_label: str | None = None,
) -> GuardResult:
    """Enforce least-privilege Entra ID / Okta RBAC before an enterprise write."""
    external_id = make_external_id("AH-RBAC", target_system, operation, case_id)
    payload = {
        "case_id": case_id,
        "actor_role": actor_role,
        "target_system": target_system,
        "operation": operation,
    }
    allowed_roles = allowed_roles_by_operation.get(operation, set())
    if actor_role not in allowed_roles:
        return _finalize(
            case_id=case_id,
            domain="cloud_rbac",
            decision=Decision.BLOCK_POLICY,
            erp_write_allowed=False,
            escalation_owner="security_ops",
            flags=["UNAUTHORIZED_ROLE_WRITE"],
            external_id=external_id,
            summary=f"Blocked {target_system}.{operation}: role '{actor_role}' not in allowlist.",
            input_payload=payload,
            prev_receipt_sha256=prev_receipt_sha256,
            evaluated_at_utc=evaluated_at_utc,
            fixture_label=fixture_label,
        )

    return _finalize(
        case_id=case_id,
        domain="cloud_rbac",
        decision=Decision.AUTO_STAGE_ERP,
        erp_write_allowed=True,
        escalation_owner="none",
        flags=[],
        external_id=external_id,
        summary=f"Authorized {target_system}.{operation} for role '{actor_role}'.",
        input_payload=payload,
        prev_receipt_sha256=prev_receipt_sha256,
        evaluated_at_utc=evaluated_at_utc,
        fixture_label=fixture_label,
    )
