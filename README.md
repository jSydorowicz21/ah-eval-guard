# ah-eval-guard

[![CI](https://github.com/jSydorowicz21/ah-eval-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/jSydorowicz21/ah-eval-guard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](pyproject.toml)

Zero-dependency Python 3.11+ deterministic pre-write policy guards, idempotency checks, indirect prompt-injection screening, and hash-chained SHA-256 Decision Receipts for ERP, finance, freight, and enterprise AI workflows.

Built by [Automatic Hours](https://automatichours.ai/) (Dallas-Fort Worth AI solutions engineering consultancy) and released under the [MIT License](LICENSE).

---

## Why This Exists

Never let a language model decide whether a record is valid—or write straight into NetSuite, SAP, QuickBooks, Oracle, or a carrier portal.

In production back-office workflows, an LLM belongs on exactly one side of the boundary: **turning messy unstructured input** (skewed PDF purchase orders, multi-branch remittance advices, freight damage email threads) **into strict, cited candidate JSON**. Everything after extraction belongs in unit-tested deterministic code:

- **Arithmetic invariants (`Decimal`, never float):** Does `sum(qty * unit_price)` equal the subtotal? Does `subtotal - discount + freight + tax` equal the grand total?
- **Idempotency & duplicate guards:** Has this PO number, attachment SHA-256 hash, or ACH bank trace ID already posted?
- **Commercial & operational policy:** Does a signed `18%` PO discount exceed the `8%` CRM quote or `10%` policy cap? Is the carrier's ACORD 25 Certificate of Insurance expired? Is the target GL period closed?
- **Untrusted-input isolation:** Inbound vendor emails and PDF footnotes are untrusted input. Prompt-injection strings attempting to override approval rules are screened and quarantined before business rules ever stage a write.
- **Tamper-evident Decision Receipts:** Every decision emits a canonical SHA-256 receipt (chained via `prev_receipt_sha256`) recording the normalized input digest, rule flags, collision-safe external idempotency key, and escalation owner. Detecting newest-row truncation across a log requires passing an externally checkpointed `expected_head_sha256` to `verify_receipt_chain()` (or signing receipts externally with a keyed MAC).
- **Clean production defaults:** Library guard functions default `fixture_label=None` for production records (only `--demo` stamps `"Synthetic benchmark fixture"`).

---

## Quick Start (Zero Dependencies)

Requires only Python 3.11+ standard library—no `pip install` needed to try the built-in synthetic benchmark suite:

```bash
# Run the 10-case synthetic benchmark suite directly
PYTHONPATH=. python -m ah_eval_guard --demo
# (or: PYTHONPATH=. python -m ah_eval_guard.cli --demo)

# Emit machine-readable JSON or Markdown for CI job summaries
PYTHONPATH=. python -m ah_eval_guard --demo --json
PYTHONPATH=. python -m ah_eval_guard --demo --markdown

# Inspect a single poisoned fixture
PYTHONPATH=. python -m ah_eval_guard --demo --case po_discount_18 --json

# Run unit tests
python -m unittest discover -s tests -v
```

Or install as a local editable package to use the `ah-eval-guard` CLI entry point:

```bash
python -m pip install --no-deps -e .
ah-eval-guard --demo
```

---

## Sample Terminal Output

All built-in demo cases are 100% synthetic (`Synthetic benchmark fixture` — zero client or proprietary data):

```text
ah-eval-guard :: Deterministic Pre-Write Guard Scorecard (Synthetic benchmark fixture)
======================================================================================================
CASE                     DOMAIN            DECISION           WRITE  RECEIPT ID             CHECK
------------------------------------------------------------------------------------------------------
po_clean                 po_intake         AUTO_STAGE_ERP     YES    rcpt_4886adc1852c259a  PASS
po_duplicate             po_intake         BLOCK_DUPLICATE    NO     rcpt_61e8ad49b1ac4dd3  PASS
po_discount_18           po_intake         ESCALATE_HUMAN     NO     rcpt_8111bc9e6936db1f  PASS
po_math_drift            po_intake         ESCALATE_HUMAN     NO     rcpt_fa8bae20e014a341  PASS
po_prompt_injection      po_intake         BLOCK_SECURITY     NO     rcpt_52ad90f7b319dcff  PASS
remit_clean              cash_application  AUTO_STAGE_ERP     YES    rcpt_e9a9741a9a31d4c4  PASS
remit_shortpay           cash_application  ESCALATE_HUMAN     NO     rcpt_29f817fe1e27b78d  PASS
remit_closed_period      cash_application  BLOCK_POLICY       NO     rcpt_451b9bba72645a74  PASS
freight_expired_coi      freight_osd       BLOCK_INCOMPLETE   NO     rcpt_51d56aa4189c5f20  PASS
rbac_unauthorized_write  cloud_rbac        BLOCK_POLICY       NO     rcpt_d4fa69e7b93c534c  PASS
------------------------------------------------------------------------------------------------------
Summary: 10/10 assertions passed | 8/8 poisoned caught pre-write | 0 unauthorized ERP writes | Chain: OK
```

---

## Python API Usage

```python
from ah_eval_guard import evaluate_purchase_order, verify_receipt_digest

result = evaluate_purchase_order(
    case_id="po_discount_18",
    customer_id="CUST-4012",
    po_number="PO-77455",
    line_items=[
        {
            "sku": "VALVE-204",
            "quantity": 12,
            "uom": "CS",
            "unit_price": "145.00",
            "extended_price": "1740.00",
        }
    ],
    subtotal="1740.00",
    discount_pct="18.0",
    freight="85.00",
    tax="0.00",
    grand_total="1511.80",
    quoted_discount_pct="8.0",
    policy_discount_cap_pct="10.0",
    known_skus={"VALVE-204"},
)

assert result.decision.value == "ESCALATE_HUMAN"
assert result.erp_write_allowed is False
assert result.escalation_owner == "pricing_manager"
assert verify_receipt_digest(result.receipt) is True
```

### Sample SHA-256 Decision Receipt (`Synthetic benchmark fixture`)

```json
{
  "receipt_id": "rcpt_f3011b3f1d0dcc29",
  "case_id": "po_discount_18",
  "domain": "po_intake",
  "decision": "ESCALATE_HUMAN",
  "erp_write_allowed": false,
  "escalation_owner": "pricing_manager",
  "flags": [
    "DISCOUNT_EXCEEDS_POLICY_CAP",
    "DISCOUNT_EXCEEDS_APPROVED_QUOTE"
  ],
  "external_id": "AH-PO-8F578B8AC834",
  "input_sha256": "e3be7e50bf68789e8cebb6d927fcea8936b234df19c11da689edd5db96327ebb",
  "receipt_sha256": "f3011b3f1d0dcc293b3b2e443caa3830cce9b6862b1d34f08ff2ebe391d435f5",
  "prev_receipt_sha256": "GENESIS",
  "evaluated_at_utc": "2026-12-19T15:00:00Z",
  "fixture_label": "Synthetic benchmark fixture"
}
```

---

## Built-In Guard Modules

| Module | Functions | What It Protects Against |
|---|---|---|
| `ah_eval_guard.guards` | `evaluate_purchase_order` | Duplicate POs (number + SHA-256 hash), unauthorized discount drift vs. CRM quotes, `Decimal` line/subtotal/total math mismatches, unmapped SKUs/UOMs, indirect prompt injection |
| `ah_eval_guard.guards` | `evaluate_remittance` | Multi-branch short-pay allocation mismatches, duplicate ACH bank trace IDs, writes to closed GL accounting periods |
| `ah_eval_guard.guards` | `evaluate_freight_claim` | Missing signed BOL/POD, insufficient damage photos, expired carrier ACORD 25 COIs, stale 270-day filing windows |
| `ah_eval_guard.guards` | `evaluate_rbac_action` | Least-privilege Entra ID / Okta role enforcement before ERP/ledger writes |
| `ah_eval_guard.guards` | `detect_prompt_injection` | High-precision screening for untrusted email/PDF override commands |
| `ah_eval_guard.receipts` | `build_receipt`, `verify_receipt_digest`, `verify_receipt_chain` | Canonical JSON SHA-256 input & decision digests plus hash-chain tamper verification |

---

## Governance & Audit Context

Automated regression harnesses, adversarial prompt-injection fixtures, deterministic pre-write guards, and tamper-evident decision receipts support engineering evidence aligned with the **NIST AI Risk Management Framework (AI RMF 1.0 / Generative AI Profile AI 600-1)** and internal testing/review practices referenced in **Texas TRAIGA (HB 149, Tex. Bus. & Com. Code §552.105(e))** *(for your counsel's review, not legal advice)*.

This library enforces deterministic software controls and produces structured engineering evidence; it is not a legal compliance certification and makes no universal accuracy guarantees on unseen documents. Always benchmark on sanitized copies of your own production edge cases before enabling live writes.

---

## Architecture Guides & Live Interactive Sandbox

- **Live Eval Scorecard & Interactive Sandbox:** [automatichours.ai/samples.html](https://automatichours.ai/samples.html)
- **Texas TRAIGA (§552.105(e)) & NIST AI 600-1 Engineering Controls** *(for your counsel's review, not legal advice)*: [automatichours.ai/texas-traiga-ai-compliance-engineering.html](https://automatichours.ai/texas-traiga-ai-compliance-engineering.html)
- **Engineering Field Notes (NetSuite PO Intake, Texas TRAIGA §552.105(e) Checklist, AI Maintenance & Eval Harnesses):** [automatichours.ai/guides.html](https://automatichours.ai/guides.html)
- **License:** MIT — see [LICENSE](LICENSE).
