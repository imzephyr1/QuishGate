from decimal import Decimal

import pytest

from quishgate.upi import compare_upi, normalize_amount

QR = "upi://pay?pa=shop@okaxis&pn=Ravi%20Stores&am=1000&cu=INR"


def test_normalize_amount_handles_symbols_and_commas():
    assert normalize_amount("₹1,500.5") == Decimal("1500.50")
    assert normalize_amount("Rs. 500") == Decimal("500.00")


def test_normalize_amount_rejects_garbage():
    assert normalize_amount("abc") is None
    assert normalize_amount("") is None


def test_amount_tamper_blocks_payment():
    result = compare_upi(QR, expected_amount="500")
    assert result["verdict"] == "BLOCKED"
    assert result["can_proceed"] is False


def test_vpa_tamper_blocks_payment():
    result = compare_upi(QR, expected_vpa="shop@paytm")
    assert result["verdict"] == "BLOCKED"


def test_name_mismatch_warns_only():
    result = compare_upi(QR, expected_amount="1000", expected_vpa="shop@okaxis",
                         expected_name="Someone Else")
    assert result["verdict"] == "WARN"
    assert result["can_proceed"] is True


def test_everything_matches():
    result = compare_upi(QR, expected_amount="1000", expected_vpa="SHOP@okaxis",
                         expected_name="ravi stores")
    assert result["verdict"] == "MATCH"


def test_qr_without_amount_warns():
    result = compare_upi("upi://pay?pa=shop@okaxis&pn=Shop", expected_amount="500")
    assert result["verdict"] == "WARN"


def test_invalid_expected_amount_raises():
    with pytest.raises(ValueError):
        compare_upi(QR, expected_amount="five hundred")


def test_non_upi_payload_raises():
    with pytest.raises(ValueError):
        compare_upi("https://example.com", expected_amount="10")


# --- Regression tests for bugs fixed in audit ---

def test_invalid_vpa_plus_expected_vpa_no_duplicate_check():
    """C5: when pa is malformed AND expected_vpa is supplied, only one upi_id
    check entry should appear (INVALID_FORMAT), not two entries."""
    result = compare_upi("upi://pay?pa=bad vpa&pn=x", expected_vpa="shop@okaxis")
    upi_id_checks = [c for c in result["checks"] if c["field"] == "upi_id"]
    assert len(upi_id_checks) == 1, (
        f"Expected exactly one upi_id check, got {len(upi_id_checks)}: {upi_id_checks}")
    assert upi_id_checks[0]["status"] == "INVALID_FORMAT"
    assert result["verdict"] == "BLOCKED"
