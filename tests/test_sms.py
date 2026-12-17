import pytest

from quishgate.sms import check_bank_sms


def test_matching_debit_sms_is_ok():
    result = check_bank_sms("Rs.500.00 debited from A/c XX1234 to VPA shop@okaxis.", "500")
    assert result["verdict"] == "OK"
    assert result["debited"] is True
    assert result["amount_found"] == "500.00"


def test_amount_mismatch_detected():
    result = check_bank_sms("INR 1,000 debited from your account.", "500")
    assert result["verdict"] == "MISMATCH"


def test_scam_wording_detected():
    result = check_bank_sms("Your KYC is pending. Urgent: share OTP to avoid block. Click here.")
    assert result["verdict"] == "SCAM_LIKELY"
    assert len(result["scam_indicators"]) >= 2


def test_single_keyword_not_enough_for_scam():
    result = check_bank_sms("Rs.200 debited. Never share your OTP with anyone.")
    assert result["verdict"] != "SCAM_LIKELY"


def test_credit_sms_is_not_a_debit():
    result = check_bank_sms("Rs.200 credited to your account.")
    assert result["verdict"] == "NOT_DEBIT"


def test_no_amount_found():
    assert check_bank_sms("Hello there")["verdict"] == "NO_AMOUNT"


def test_empty_sms_rejected():
    with pytest.raises(ValueError):
        check_bank_sms("   ")


# --- Regression tests for bugs fixed in audit ---

def test_scam_keyword_requires_word_boundary():
    """H4: 'unblocked' must not trigger the 'blocked' scam keyword."""
    result = check_bank_sms("Your network has been unblocked by the operator.")
    assert "blocked" not in result["scam_indicators"]
    assert result["verdict"] != "SCAM_LIKELY"


def test_scam_keyword_whole_word_still_detected():
    """H4: 'blocked' as a standalone word must still be detected."""
    result = check_bank_sms("Your account is blocked. OTP required. Click here.")
    assert "blocked" in result["scam_indicators"]
    assert result["verdict"] == "SCAM_LIKELY"
