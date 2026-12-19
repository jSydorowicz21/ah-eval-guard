"""ah-eval-guard: Deterministic pre-write guards and SHA-256 decision receipts."""

from .guards import (
    Decision,
    GuardResult,
    detect_prompt_injection,
    evaluate_freight_claim,
    evaluate_purchase_order,
    evaluate_rbac_action,
    evaluate_remittance,
    make_external_id,
)
from .receipts import (
    DecisionReceipt,
    build_receipt,
    canonical_json,
    sha256_hex,
    verify_receipt_chain,
    verify_receipt_digest,
)

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "Decision",
    "DecisionReceipt",
    "GuardResult",
    "build_receipt",
    "canonical_json",
    "detect_prompt_injection",
    "evaluate_freight_claim",
    "evaluate_purchase_order",
    "evaluate_rbac_action",
    "evaluate_remittance",
    "make_external_id",
    "sha256_hex",
    "verify_receipt_chain",
    "verify_receipt_digest",
]
