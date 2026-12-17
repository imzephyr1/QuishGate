import pytest

from quishgate.risk_engine import analyze, detect_type


def codes(result):
    return {f.code for f in result.findings}


@pytest.mark.parametrize("payload,expected", [
    ("https://www.onlinesbi.sbi/", "url"),
    ("bit.ly/abc", "url"),
    ("upi://pay?pa=shop@okaxis&pn=Shop", "upi"),
    ("WIFI:T:WPA;S:Cafe;P:pass;;", "wifi"),
    ("BEGIN:VCARD\nVERSION:3.0\nEND:VCARD", "vcard"),
    ("SMSTO:+919999999999:hi", "sms"),
    ("tel:+919999999999", "phone"),
    ("Hello world", "text"),
])
def test_detect_type(payload, expected):
    assert detect_type(payload) == expected


def test_legitimate_bank_url_is_safe():
    result = analyze("https://www.onlinesbi.sbi/")
    assert result.score == 0
    assert result.level == "SAFE"
    assert result.action == "SAFE"


def test_sbi_lookalike_is_blocked():
    result = analyze("http://sbi-secure-login.xyz/verify")
    assert "BRAND_IMPERSONATION" in codes(result)
    assert "SUSPICIOUS_TLD" in codes(result)
    assert "NO_HTTPS" in codes(result)
    assert result.level in ("HIGH", "CRITICAL")
    assert result.action == "BLOCKED"


def test_raw_ip_host_is_high_risk():
    result = analyze("http://192.168.1.10/login")
    assert "RAW_IP_HOST" in codes(result)
    assert result.level == "HIGH"


def test_shortener_flagged():
    result = analyze("https://bit.ly/abc")
    assert "SHORTENER" in codes(result)
    # SHORTENER adds 25 pts → score=25 → MEDIUM (threshold: score ≥ 25)
    assert result.level == "MEDIUM"
    assert result.action == "REVIEW"


def test_at_symbol_credential_trick():
    result = analyze("https://paypal.com@evil.tk/")
    assert "AT_SYMBOL" in codes(result)
    # AT_SYMBOL (30) + SUSPICIOUS_TLD .tk (20) = 50 → HIGH (threshold: score ≥ 50)
    assert result.level == "HIGH"
    assert result.action == "BLOCKED"


def test_upi_collect_mode_flagged():
    result = analyze("upi://pay?pa=shop@okaxis&pn=Shop&am=500&mode=01")
    assert "COLLECT_MODE" in codes(result)


def test_upi_invalid_vpa_flagged():
    result = analyze("upi://pay?pa=bad vpa&pn=x")
    assert "INVALID_VPA" in codes(result)


def test_plain_text_is_safe():
    result = analyze("Hello world")
    # Unrecognised text gets UNVERIFIED_PAYLOAD (+5 pts) so it is LOW, not SAFE.
    assert result.score == 5
    assert any(f.code == "UNVERIFIED_PAYLOAD" for f in result.findings)
    assert result.level == "LOW"


def test_score_is_capped_at_100():
    payload = "http://192.168.1.1:8443/secure/login/verify?redirect=x&a=%41%42%43"
    result = analyze(payload)
    assert result.score <= 100


def test_empty_payload_rejected():
    with pytest.raises(ValueError):
        analyze("   ")


# --- Regression tests for new features ---

def test_javascript_scheme_is_critical():
    """Phase 8: javascript: scheme must score 100 and level CRITICAL."""
    result = analyze("javascript:alert(1)")
    assert result.level == "CRITICAL"
    assert result.score == 100
    assert any(f.code == "DANGEROUS_SCHEME" for f in result.findings)


def test_data_scheme_is_critical():
    """Phase 8: data: scheme must be blocked."""
    result = analyze("data:text/html,<b>hi</b>")
    assert result.level == "CRITICAL"
    assert result.payload_type == "dangerous"


def test_unknown_text_marked_unverified():
    """Phase 8: unrecognised plain text gets UNVERIFIED_PAYLOAD finding."""
    result = analyze("some random plain text with no url")
    codes = {f.code for f in result.findings}
    assert "UNVERIFIED_PAYLOAD" in codes


# --- Regression tests for bugs fixed in audit ---

def test_brand_check_does_not_fire_on_substring():
    """H3: 'axis' inside 'galaxistech.com' must not trigger BRAND_IMPERSONATION."""
    result = analyze("https://www.galaxistech.com/page")
    assert "BRAND_IMPERSONATION" not in codes(result)


def test_brand_check_fires_on_label_prefix():
    """H3: 'sbi-secure.xyz' should still trigger BRAND_IMPERSONATION."""
    result = analyze("https://sbi-secure.xyz/login")
    assert "BRAND_IMPERSONATION" in codes(result)


def test_url_encoded_check_uses_query_string_only():
    """C4: percent-encoding in path only must not trigger URL_ENCODED."""
    result = analyze("https://example.com/a%20b%20c%20d?plain=1")
    assert "URL_ENCODED" not in codes(result)


def test_url_encoded_check_fires_on_encoded_query():
    """C4: three or more percent-encoded values in the query must trigger URL_ENCODED."""
    result = analyze("https://example.com/page?a=%41&b=%42&c=%43")
    assert "URL_ENCODED" in codes(result)
