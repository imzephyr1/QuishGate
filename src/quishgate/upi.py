"""UPI payment QR parsing and poster-vs-QR tamper comparison.

Why: a tampered sticker changes the amount (am), payee UPI ID (pa), or payee
name (pn) inside the QR. We compare those fields against what the poster or
receipt says and block the handoff on any money-relevant mismatch.
"""
from __future__ import annotations

import re
from decimal import Decimal, InvalidOperation
from urllib.parse import parse_qsl, urlsplit

VPA_RE = re.compile(r"^[A-Za-z0-9.\-_]{2,256}@[A-Za-z][A-Za-z0-9]{1,63}$")
AMOUNT_RE = re.compile(r"^\d{1,8}(\.\d{1,2})?$")
PREFIX_RE = re.compile(r"(?i)^(₹|rs\.?|inr)\s*")
# Standard UPI parameters; anything else is reported as unknown.
KNOWN_PARAMS = {"pa", "pn", "am", "cu", "tn", "mc", "tr", "mode", "url", "sign", "mam", "orgid"}


def parse_upi(payload: str) -> dict:
    """Parse a upi://pay?... string into its key fields. Raises ValueError if not UPI."""
    parts = urlsplit(payload.strip())
    if parts.scheme.lower() != "upi":
        raise ValueError("Not a UPI payload (expected upi://...)")
    params: dict[str, str] = {}
    for key, value in parse_qsl(parts.query, keep_blank_values=True):
        params.setdefault(key.lower(), value)
    return {
        "action": parts.netloc.lower(),
        "pa": params.get("pa", ""),
        "pn": params.get("pn", ""),
        "am": params.get("am", ""),
        "mode": params.get("mode", ""),
        "unknown": sorted(k for k in params if k not in KNOWN_PARAMS),
    }


def is_valid_vpa(vpa: str) -> bool:
    return bool(VPA_RE.fullmatch(vpa or ""))


def normalize_amount(value: str | None) -> Decimal | None:
    """Turn '₹1,500.5', 'Rs. 500', '500' into Decimal. Returns None if invalid."""
    if value is None:
        return None
    cleaned = PREFIX_RE.sub("", value.strip()).replace(",", "").replace(" ", "")
    if not AMOUNT_RE.fullmatch(cleaned):
        return None
    try:
        return Decimal(cleaned).quantize(Decimal("0.01"))
    except InvalidOperation:
        return None


def _norm_name(name: str) -> str:
    return " ".join(name.split()).casefold()


def compare_upi(payload: str, expected_amount: str | None = None,
                expected_vpa: str | None = None, expected_name: str | None = None) -> dict:
    """Compare a UPI QR against poster/receipt values.

    Verdicts:
      BLOCKED  -> amount or UPI ID mismatch, or invalid VPA. Do not pay.
      WARN     -> payee name mismatch, amount not fixed in QR, or collect request.
      MATCH    -> every provided expected value matches.
    Raises ValueError for malformed input so the API can return 400.
    """
    info = parse_upi(payload)
    exp_am = None
    if expected_amount:
        exp_am = normalize_amount(expected_amount)
        if exp_am is None:
            raise ValueError("expected_amount is not a valid amount")

    checks: list[dict] = []
    blocked = False
    warned = False

    if info["pa"] and not is_valid_vpa(info["pa"]):
        blocked = True
        checks.append({"field": "upi_id", "status": "INVALID_FORMAT",
                       "expected": None, "actual": info["pa"]})
    if not info["pa"]:
        blocked = True
        checks.append({"field": "upi_id", "status": "MISSING", "expected": None, "actual": ""})

    if exp_am is not None:
        qr_am = normalize_amount(info["am"]) if info["am"] else None
        if info["am"] and qr_am is None:
            blocked = True
            status = "INVALID_FORMAT"
        elif qr_am is None:
            warned = True
            status = "NOT_FIXED"
        elif qr_am != exp_am:
            blocked = True
            status = "MISMATCH"
        else:
            status = "MATCH"
        checks.append({"field": "amount", "status": status,
                       "expected": str(exp_am), "actual": info["am"]})

    if expected_vpa:
        # Only compare against the expected VPA when the QR's UPI ID is itself
        # well-formed.  If it already failed format validation above, a second
        # 'upi_id' check row (MATCH or MISMATCH) in the same response is
        # misleading — the operative finding is INVALID_FORMAT, not a comparison.
        pa_format_ok = info["pa"] and is_valid_vpa(info["pa"])
        if pa_format_ok:
            same = info["pa"].lower() == expected_vpa.strip().lower()
            if not same:
                blocked = True
            checks.append({"field": "upi_id", "status": "MATCH" if same else "MISMATCH",
                           "expected": expected_vpa.strip(), "actual": info["pa"]})
        # If the format is bad, the existing INVALID_FORMAT/MISSING check is
        # already marked blocked; no second row is needed.

    if expected_name:
        same = _norm_name(info["pn"]) == _norm_name(expected_name)
        if not same:
            warned = True
        checks.append({"field": "payee_name", "status": "MATCH" if same else "MISMATCH",
                       "expected": expected_name.strip(), "actual": info["pn"]})

    if info["mode"] == "01":
        warned = True

    if blocked:
        verdict = "BLOCKED"
        message = "TAMPER DETECTED: payment handoff blocked. Do not pay this QR."
    elif warned:
        verdict = "WARN"
        message = "Review before paying: a non-critical field differs or the QR is a collect request."
    elif not checks and info["mode"] != "01":
        verdict = "NOTHING_TO_COMPARE"
        message = "No expected values given. Enter poster/receipt values to compare."
    else:
        verdict = "MATCH"
        message = "QR matches the expected poster/receipt values."

    return {
        "verdict": verdict,
        "can_proceed": verdict != "BLOCKED",
        "message": message,
        "checks": checks,
        "qr": info,
    }
