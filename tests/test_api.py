import pytest

pytest.importorskip("flask")

from quishgate.app import create_app  # noqa: E402
from quishgate.config import Settings  # noqa: E402


@pytest.fixture()
def client(tmp_path):
    settings = Settings(host="127.0.0.1", port=8080, max_payload_length=2048,
                        max_sms_length=1000, debug=False,
                        db_path=str(tmp_path / "api.db"))
    app = create_app(settings)
    app.config["TESTING"] = True
    with app.test_client() as c:
        yield c


def test_health_and_security_headers(client):
    resp = client.get("/api/health")
    assert resp.status_code == 200
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert "default-src 'self'" in resp.headers["Content-Security-Policy"]


def test_dashboard_served(client):
    resp = client.get("/")
    assert resp.status_code == 200
    assert b"QuishGate" in resp.data


def test_analyze_requires_json_object(client):
    assert client.post("/api/analyze", data="x", content_type="text/plain").status_code == 400


def test_analyze_rejects_missing_and_oversized(client):
    assert client.post("/api/analyze", json={}).status_code == 400
    assert client.post("/api/analyze", json={"payload": "a" * 3000}).status_code == 413


def test_analyze_returns_risk_and_records_history(client):
    resp = client.post("/api/analyze", json={"payload": "http://192.168.1.10/login"})
    body = resp.get_json()
    assert body["level"] == "HIGH" and body["action"] == "BLOCKED"
    history = client.get("/api/history").get_json()["items"]
    assert len(history) == 1 and history[0]["content"] == "http://192.168.1.10/login"


def test_history_capped_at_25(client):
    for i in range(30):
        client.post("/api/analyze", json={"payload": f"hello {i}"})
    assert len(client.get("/api/history").get_json()["items"]) == 25


def test_history_clear(client):
    client.post("/api/analyze", json={"payload": "hello"})
    client.delete("/api/history")
    assert client.get("/api/history").get_json()["items"] == []


def test_upi_compare_blocks_and_logs(client):
    resp = client.post("/api/upi/compare", json={
        "payload": "upi://pay?pa=shop@okaxis&pn=Shop&am=1000", "expected_amount": "500"})
    assert resp.get_json()["verdict"] == "BLOCKED"
    assert client.get("/api/stats").get_json()["tamper"] == 1


def test_upi_bad_expected_amount_is_400(client):
    resp = client.post("/api/upi/compare", json={
        "payload": "upi://pay?pa=shop@okaxis", "expected_amount": "abc"})
    assert resp.status_code == 400


def test_sms_scam_logged_and_masked(client):
    client.post("/api/sms/check", json={
        "sms": "KYC pending, urgent refund. Acct 98765432. Click link."})
    logs = client.get("/api/logs?kind=sms").get_json()["items"]
    assert len(logs) == 1 and "98765432" not in logs[0]["content"]
    assert client.get("/api/stats").get_json()["scam"] == 1


# --- Regression tests for bugs fixed in audit ---

def test_history_includes_upi_and_sms_events(client):
    """C3: /api/history must not be filtered to kind='qr' only."""
    client.post("/api/upi/compare", json={
        "payload": "upi://pay?pa=shop@okaxis&pn=Shop&am=500", "expected_amount": "500"})
    client.post("/api/sms/check", json={"sms": "Rs.500 debited from account."})
    items = client.get("/api/history").get_json()["items"]
    kinds = {i["kind"] for i in items}
    assert "upi" in kinds or "sms" in kinds, (
        "history must include non-QR events")


def test_analyze_upi_payload_stored_as_upi_kind(client):
    """M4: a UPI payload sent to /api/analyze must be stored as kind='upi'."""
    client.post("/api/analyze", json={"payload": "upi://pay?pa=shop@okaxis&pn=Shop&am=200"})
    logs = client.get("/api/logs?kind=upi").get_json()["items"]
    assert len(logs) >= 1, "UPI payload analyzed via /api/analyze should be stored as kind=upi"


def test_url_encoding_check_uses_query_only(client):
    """C4: percent signs in the host/path must not trigger URL_ENCODED."""
    # This URL has %20 in the path but nothing suspicious in the query string.
    resp = client.post("/api/analyze", json={"payload": "https://example.com/my%20page%20here?x=1"})
    body = resp.get_json()
    codes = {f["code"] for f in body["findings"]}
    assert "URL_ENCODED" not in codes, (
        "URL_ENCODED should not fire for percent-encoding in path only")


def test_logs_search_is_literal_and_bounded(client):
    client.post("/api/analyze", json={"payload": "hello"})
    assert client.get("/api/logs?q=%25").get_json()["items"] == []
    assert len(client.get("/api/logs?q=hello").get_json()["items"]) == 1
    assert client.get("/api/logs?q=" + "a" * 101).status_code == 400


def test_logs_rejects_bad_kind_and_limit(client):
    assert client.get("/api/logs?kind=drop_table").status_code == 400
    assert client.get("/api/logs?limit=9999").status_code == 400
    assert client.get("/api/logs?limit=abc").status_code == 400


def test_unknown_route_is_json_404(client):
    resp = client.get("/api/nope")
    assert resp.status_code == 404 and "error" in resp.get_json()
