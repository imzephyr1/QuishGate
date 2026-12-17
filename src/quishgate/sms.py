"""Post-payment bank debit SMS verification.

Why: after paying, the bank SMS is the ground truth for what actually left the
account. We extract the first rupee amount and compare it with the expected one.
Scam wording is flagged separately because phishing SMS often mimic bank alerts.
"""
from __future__ import annotations

import re

from .upi import normalize_amount

AMOUNT_RE = re.compile(r"(?i)(?:rs\.?|inr|₹)\s*([0-9][0-9,]*(?:\.\d{1,2})?)")
DEBIT_RE = re.compile(r"(?i)\b(debited|dr|spent|paid|withdrawn)\b")
SCAM_KEYWORDS = (
    "kyc", "otp", "urgent", "refund", "lottery", "prize", "suspend",
    "blocked", "verify", "click", "reward", "cashback",
)
# Pre-compiled word-boundary pattern for scam keyword detection.
# Using plain substring matching ('k in body.lower()') causes false positives:
#   "blocked" matches "unblocked" (network restoration SMS)
#   "click" matches "clickbait" (benign article link in an SMS)
#   "otp" matches "totp" (authenticator-related SMS)
# \b anchors ensure we match whole words only.
_SCAM_RE = re.compile(
    r"\b(?:" + "|".join(re.escape(k) for k in SCAM_KEYWORDS) + r")\b",
    re.IGNORECASE,
)


def check_bank_sms(text: str, expected_amount: str | None = None) -> dict:
    """Check a pasted bank SMS. Raises ValueError for empty or malformed input.

    Verdicts (highest priority first): SCAM_LIKELY, MISMATCH, NOT_DEBIT, NO_AMOUNT, OK.
    Note: real bank SMS can say 'do not share OTP', so one keyword alone is not
    enough. Two or more scam keywords are required for SCAM_LIKELY.
    """
    body = (text or "").strip()
    if not body:
        raise ValueError("SMS text is empty")

    found = None
    for match in AMOUNT_RE.finditer(body):
        found = normalize_amount(match.group(1))
        if found is not None:
            break

    exp = None
    if expected_amount:
        exp = normalize_amount(expected_amount)
        if exp is None:
            raise ValueError("expected_amount is not a valid amount")

    debited = bool(DEBIT_RE.search(body))
    scam_hits = _SCAM_RE.findall(body.lower())
    # Deduplicate while preserving order (the same keyword may appear twice).
    seen: set[str] = set()
    scam_hits = [k for k in scam_hits if not (k in seen or seen.add(k))]  # type: ignore[func-returns-value]

    if len(scam_hits) >= 2:
        verdict = "SCAM_LIKELY"
        message = "Scam-like wording found. Do not click links or share OTPs. Verify with your bank directly."
    elif exp is not None and found is not None and found != exp:
        verdict = "MISMATCH"
        message = f"Debited amount {found} differs from expected {exp}. Contact your bank."
    elif found is not None and not debited:
        verdict = "NOT_DEBIT"
        message = "Amount found, but the SMS does not describe a debit."
    elif found is None:
        verdict = "NO_AMOUNT"
        message = "No rupee amount found in this SMS."
    else:
        verdict = "OK"
        message = "Debit SMS amount matches the expected amount."

    return {
        "verdict": verdict,
        "message": message,
        "debited": debited,
        "amount_found": str(found) if found is not None else None,
        "expected": str(exp) if exp is not None else None,
        "scam_indicators": scam_hits,
    }
