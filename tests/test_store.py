from quishgate.store import RETENTION, EventStore, mask_sensitive


def make_store(tmp_path):
    return EventStore(tmp_path / "events.db")


def test_mask_sensitive_hides_long_digit_runs():
    assert mask_sensitive("A/c 12345678 ok") == "A/c ******** ok"
    assert mask_sensitive("Rs.500") == "Rs.500"


def test_sms_content_is_masked_on_store(tmp_path):
    store = make_store(tmp_path)
    store.record("sms", "sms", None, "OK", "s", "Rs.500 debited from 12345678")
    row = store.list_events(kind="sms")[0]
    assert "12345678" not in row["content"]


def test_qr_content_is_kept_intact(tmp_path):
    store = make_store(tmp_path)
    store.record("qr", "upi", 10, "LOW", "s", "upi://pay?pa=shop@okaxis&am=12345678")
    assert store.list_events(kind="qr")[0]["content"].endswith("12345678")


def test_query_wildcards_are_literal(tmp_path):
    store = make_store(tmp_path)
    store.record("qr", "text", 0, "SAFE", "s", "Hello")
    assert store.list_events(query="%") == []
    assert store.list_events(query="_") == []
    assert len(store.list_events(query="Hell")) == 1


def test_history_limit_is_respected(tmp_path):
    store = make_store(tmp_path)
    for i in range(30):
        store.record("qr", "text", 0, "SAFE", "s", f"item {i}")
    assert len(store.list_events(kind="qr", limit=25)) == 25


def test_retention_cap_enforced(tmp_path):
    store = make_store(tmp_path)
    for i in range(RETENTION + 15):
        store.record("qr", "text", 0, "SAFE", "s", f"item {i}")
    assert len(store.list_events(limit=1000)) == RETENTION


def test_clear_and_stats(tmp_path):
    store = make_store(tmp_path)
    store.record("upi", "upi", None, "BLOCKED", "s", "upi://pay?pa=a@b")
    store.record("sms", "sms", None, "SCAM_LIKELY", "s", "kyc")
    stats = store.stats()
    assert stats["total"] == 2
    assert stats["blocked"] == 2
    assert stats["tamper"] == 1
    assert stats["scam"] == 1
    store.clear()
    assert store.stats()["total"] == 0
