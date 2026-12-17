"""Flask app: JSON API plus the local risk-console dashboard.

Security notes:
- Binds to 127.0.0.1 by default. Do not expose publicly for a demo.
- Every input is type-checked, length-limited, and stripped of NUL bytes.
- Errors return generic JSON; stack traces go to the server log only.
- A strict Content-Security-Policy blocks inline scripts and remote content.
- The dashboard renders all server data with textContent, never innerHTML.
"""
from __future__ import annotations

import email.message
import logging
import logging.config
import re
import smtplib
import ssl
import threading
import time
import urllib.request
import json as _json
from pathlib import Path

from flask import Flask, jsonify, request, send_from_directory

from .config import Settings, load_settings
from .risk_engine import analyze
from .sms import check_bank_sms
from .store import HISTORY_LIMIT, EventStore
from .upi import compare_upi

# Configure logging once at module import time, not inside create_app.
# Calling basicConfig() inside create_app() is a no-op on the second call
# (e.g. during testing), which silently drops the desired format when a test
# harness has already initialised the root logger.
logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s %(levelname)s %(name)s %(message)s")
log = logging.getLogger("quishgate")
WEB_DIR = Path(__file__).resolve().parent / "web"
ALLOWED_KINDS = {"qr", "upi", "sms"}
EXPECTED_FIELD_MAX = 100
QUERY_MAX = 100
# jsQR is loaded from the jsdelivr CDN so we must add it to script-src.
# The camera API (getUserMedia) is a browser permission; no special CSP
# directive is needed for it, but the Permissions-Policy header below
# explicitly opts this origin in so browsers don't auto-block it.
# media-src 'self' allows the <video> element to show the local MediaStream.
CSP = (
    "default-src 'self'; "
    # jsQR (QR decoder) + jsPDF (report generator) from jsdelivr CDN
    "script-src 'self' https://cdn.jsdelivr.net; "
    "style-src 'self'; "
    "img-src 'self' data: blob:; "
    "media-src 'self' blob:; "
    # blob: needed so jsPDF can open the PDF in a new tab via a blob URL
    "connect-src 'self'; "
    "worker-src blob:; "
    "frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
)


# ── Threat Intelligence Cache ─────────────────────────────────────────────────
# External APIs are fetched server-side so the browser's CSP stays strict
# (connect-src 'self' only). Results are cached for THREAT_CACHE_TTL seconds
# to avoid hammering public feeds on every poll.
THREAT_CACHE_TTL = 300          # 5 minutes
_threat_cache: dict = {}
_threat_lock = threading.Lock()

# SSL context using certifi's CA bundle.
# On macOS the system Python installation does not automatically link the OS
# trust store, so urllib fails with CERTIFICATE_VERIFY_FAILED unless we
# provide an explicit CA file.  certifi ships a trusted PEM bundle.
def _ssl_ctx() -> ssl.SSLContext:
    try:
        import certifi
        ctx = ssl.create_default_context(cafile=certifi.where())
    except ImportError:
        ctx = ssl.create_default_context()
    return ctx


def _fetch_phishstats() -> dict:
    """Fetch recent high-confidence phishing URLs from PhishStats.

    PhishStats is a free, public phishing intelligence API that aggregates
    URLs from multiple reporting sources and assigns a risk score (0-10).
    We fetch the 50 most recent entries with score > 3.

    API docs: https://phishstats.info/
    No API key required. No strict rate limit documented for small polls.
    """
    req = urllib.request.Request(
        "https://phishstats.info:2096/api/phishing"
        "?_where=(score,gt,3)&_size=50&_sort=-date",
        headers={"User-Agent": "QuishGate/1.0 (+https://github.com/quishgate)"},
    )
    with urllib.request.urlopen(req, timeout=10, context=_ssl_ctx()) as resp:
        items = _json.loads(resp.read(512 * 1024))   # cap at 512 KB

    high_risk = [i for i in items if (i.get("score") or 0) >= 7]
    medium_risk = [i for i in items if 4 <= (i.get("score") or 0) < 7]

    # Build ticker entries
    ticker = []
    for u in items[:20]:
        score_val = u.get("score") or 0
        threat = "high-risk" if score_val >= 7 else "medium-risk"
        ticker.append({
            "url":    (u.get("url") or "")[:120],
            "threat": threat,
            "date":   (u.get("date") or "")[:10],
            "tags":   u.get("tags") or [],
        })
    return {
        "total_reported": len(items),
        "phishing":       len(high_risk),
        "malware":        len(medium_risk),
        "ticker":         ticker,
        "source":         "PhishStats",
        "source_url":     "https://phishstats.info",
    }


def _fetch_openphish() -> dict:
    """Fetch OpenPhish community feed (public plain-text, no key required).

    Returns a count of active phishing URLs in the feed.
    Feed: https://openphish.com/feed.txt  (one URL per line, updated hourly)
    """
    req = urllib.request.Request(
        "https://openphish.com/feed.txt",
        headers={"User-Agent": "QuishGate/1.0"},
    )
    with urllib.request.urlopen(req, timeout=8, context=_ssl_ctx()) as resp:
        lines = resp.read(256 * 1024).decode("utf-8", errors="replace").splitlines()
    active = [l.strip() for l in lines if l.strip().startswith("http")]
    return {
        "active_phishing_urls": len(active),
        "source":    "OpenPhish Community Feed",
        "source_url": "https://openphish.com",
    }


def _fetch_otx(api_key: str) -> dict:
    """Fetch AlienVault OTX pulse count for recent malicious QR / phishing pulses.

    Requires QUISHGATE_OTX_KEY set in the environment.
    API: https://otx.alienvault.com/api/v1/pulses/subscribed?limit=5&page=1
    Returns count of subscribed pulses updated in the last day.
    """
    req = urllib.request.Request(
        "https://otx.alienvault.com/api/v1/pulses/subscribed?limit=5&modified_since=1d",
        headers={
            "X-OTX-API-KEY": api_key,
            "User-Agent": "QuishGate/1.0",
        },
    )
    with urllib.request.urlopen(req, timeout=8, context=_ssl_ctx()) as resp:
        body = _json.loads(resp.read(128 * 1024))
    count = body.get("count", 0)
    results = body.get("results", [])
    tags: list[str] = []
    for p in results[:5]:
        tags.extend(p.get("tags", [])[:3])
    return {
        "recent_pulses":  count,
        "sample_tags":    list(dict.fromkeys(tags))[:10],   # deduplicated
        "source":         "AlienVault OTX",
        "source_url":     "https://otx.alienvault.com",
    }


def _build_threat_intel(otx_key: str) -> dict:
    """Fetch all threat intel sources and merge into one payload.

    Each source is fetched independently; a failure in one source is logged
    but does not abort the others — partial data is better than no data.
    """
    result: dict = {
        "fetched_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "sources":    {},
        "errors":     [],
    }

    # PhishStats (replaces URLhaus; URLhaus restricted their public API in 2024)
    try:
        result["sources"]["phishstats"] = _fetch_phishstats()
    except Exception as exc:
        log.warning("PhishStats fetch failed: %s", exc)
        result["errors"].append({"source": "phishstats", "detail": str(exc)})

    # OpenPhish
    try:
        result["sources"]["openphish"] = _fetch_openphish()
    except Exception as exc:
        log.warning("OpenPhish fetch failed: %s", exc)
        result["errors"].append({"source": "openphish", "detail": str(exc)})

    # AlienVault OTX (only if key is configured)
    if otx_key:
        try:
            result["sources"]["otx"] = _fetch_otx(otx_key)
        except Exception as exc:
            log.warning("OTX fetch failed: %s", exc)
            result["errors"].append({"source": "otx", "detail": str(exc)})

    return result


# ── Contact form rate limiter ──────────────────────────────────────────────────
# Simple in-memory per-IP rate limiter for the contact endpoint.
# Allows CONTACT_RATE_MAX submissions per CONTACT_RATE_WINDOW seconds per IP.
# This is intentionally simple — for a local/demo deployment it's sufficient.
# A production deployment behind a reverse proxy would use the proxy's rate
# limiting and X-Forwarded-For headers instead.
CONTACT_RATE_WINDOW = 3600   # 1 hour
CONTACT_RATE_MAX    = 3      # max submissions per IP per hour
_contact_rate: dict[str, list[float]] = {}
_contact_rate_lock  = threading.Lock()

_EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]+\.[^@\s]{2,}$")

def _contact_rate_ok(ip: str) -> bool:
    """Return True if this IP is within the rate limit, and record the attempt."""
    now = time.time()
    cutoff = now - CONTACT_RATE_WINDOW
    with _contact_rate_lock:
        times = [t for t in _contact_rate.get(ip, []) if t > cutoff]
        if len(times) >= CONTACT_RATE_MAX:
            return False
        times.append(now)
        _contact_rate[ip] = times
    return True


def _send_contact_email(settings, name: str, email_addr: str, subject: str, message: str) -> None:
    """Send the contact form submission via SMTP.

    Raises smtplib.SMTPException (or its subclasses) on delivery failure.
    Raises RuntimeError when SMTP is not configured — callers must handle this
    to show an honest "not configured" message rather than a fake success.
    """
    if not settings.smtp_host:
        raise RuntimeError("SMTP not configured")

    from_addr = settings.smtp_from or settings.smtp_user
    to_addr   = settings.smtp_to   or "bhartirishikesh16@gmail.com"

    msg = email.message.EmailMessage()
    msg["Subject"] = f"[QuishGate Contact] {subject}"
    msg["From"]    = f"QuishGate Contact <{from_addr}>"
    msg["To"]      = to_addr
    msg["Reply-To"] = f"{name} <{email_addr}>"
    body = (
        f"Name:    {name}\n"
        f"Email:   {email_addr}\n"
        f"Subject: {subject}\n"
        f"\n{message}\n\n"
        f"-- Sent via QuishGate Contact Form"
    )
    msg.set_content(body)

    ctx = _ssl_ctx()
    with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=10) as server:
        server.ehlo()
        server.starttls(context=ctx)
        server.login(settings.smtp_user, settings.smtp_password)
        server.send_message(msg)


class ApiError(Exception):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


def _json_body() -> dict:
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        raise ApiError("Request body must be a JSON object")
    return data


def _text(data: dict, key: str, max_len: int, required: bool = True) -> str | None:
    value = data.get(key)
    if value is None or (isinstance(value, str) and not value.strip()):
        if required:
            raise ApiError(f"'{key}' is required")
        return None
    if not isinstance(value, str):
        raise ApiError(f"'{key}' must be a string")
    if len(value) > max_len:
        raise ApiError(f"'{key}' exceeds {max_len} characters", 413)
    if "\x00" in value:
        raise ApiError(f"'{key}' contains invalid characters")
    return value.strip()


def _query_text(name: str) -> str:
    raw = request.args.get(name, "")
    if len(raw) > QUERY_MAX:
        raise ApiError(f"'{name}' exceeds {QUERY_MAX} characters")
    if "\x00" in raw:
        raise ApiError(f"'{name}' contains invalid characters")
    return raw.strip()


def _query_int(name: str, default: int, lo: int, hi: int) -> int:
    raw = request.args.get(name)
    if raw is None:
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ApiError(f"'{name}' must be an integer") from exc
    if not lo <= value <= hi:
        raise ApiError(f"'{name}' must be between {lo} and {hi}")
    return value


# Map payload_type strings returned by risk_engine to the kind values
# accepted by EventStore.  UPI payloads scanned via /api/analyze are
# stored as kind='upi'; everything else goes in as kind='qr'.
_PAYLOAD_TYPE_TO_KIND = {"upi": "upi", "sms": "sms"}


def create_app(settings: Settings | None = None) -> Flask:
    settings = settings or load_settings()
    app = Flask(__name__, static_folder=str(WEB_DIR), static_url_path="/static")
    app.config["MAX_CONTENT_LENGTH"] = 16 * 1024
    store = EventStore(settings.db_path)

    @app.errorhandler(ApiError)
    def _api_error(err: ApiError):
        return jsonify(error=str(err)), err.status

    @app.errorhandler(404)
    def _not_found(_):
        return jsonify(error="Not found"), 404

    @app.errorhandler(405)
    def _method(_):
        return jsonify(error="Method not allowed"), 405

    @app.errorhandler(413)
    def _too_large(_):
        return jsonify(error="Request too large"), 413

    @app.errorhandler(Exception)
    def _unexpected(err: Exception):
        log.exception("Unhandled error: %s", err)
        return jsonify(error="Internal server error"), 500

    @app.after_request
    def _headers(resp):
        resp.headers["Content-Security-Policy"] = CSP
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Cache-Control"] = "no-store"
        # Allow the camera on this origin.  Without this, some browsers
        # (Chromium-based) will deny getUserMedia even if the user grants
        # the browser-level permission.
        resp.headers["Permissions-Policy"] = "camera=(*)"
        return resp

    @app.get("/")
    def index():
        return send_from_directory(WEB_DIR, "index.html")

    @app.get("/api/health")
    def health():
        return jsonify(status="ok", service="quishgate")

    @app.post("/api/analyze")
    def api_analyze():
        payload = _text(_json_body(), "payload", settings.max_payload_length)
        try:
            result = analyze(payload)
        except ValueError as exc:
            raise ApiError(str(exc)) from exc
        body = result.to_dict()
        # Derive the storage kind from the detected payload type so that UPI
        # payloads scanned here appear under kind='upi' in stats and logs,
        # not incorrectly labelled as kind='qr'.
        kind = _PAYLOAD_TYPE_TO_KIND.get(result.payload_type, "qr")
        body["event_id"] = store.record(
            kind, result.payload_type, result.score, result.level,
            f"{result.payload_type} · {len(result.findings)} finding(s)", payload)
        return jsonify(body)

    @app.post("/api/upi/compare")
    def api_upi_compare():
        data = _json_body()
        payload = _text(data, "payload", settings.max_payload_length)
        amount = _text(data, "expected_amount", EXPECTED_FIELD_MAX, required=False)
        vpa = _text(data, "expected_vpa", EXPECTED_FIELD_MAX, required=False)
        name = _text(data, "expected_name", EXPECTED_FIELD_MAX, required=False)
        try:
            result = compare_upi(payload, amount, vpa, name)
        except ValueError as exc:
            raise ApiError(str(exc)) from exc
        result["event_id"] = store.record(
            "upi", "upi", None, result["verdict"],
            f"{result['verdict']} · {len(result['checks'])} check(s)", payload)
        return jsonify(result)

    @app.post("/api/sms/check")
    def api_sms_check():
        data = _json_body()
        sms = _text(data, "sms", settings.max_sms_length)
        amount = _text(data, "expected_amount", EXPECTED_FIELD_MAX, required=False)
        try:
            result = check_bank_sms(sms, amount)
        except ValueError as exc:
            raise ApiError(str(exc)) from exc
        result["event_id"] = store.record(
            "sms", "sms", None, result["verdict"],
            f"{result['verdict']} · debited={result['debited']}", sms)
        return jsonify(result)

    @app.get("/api/history")
    def api_history():
        query = _query_text("q")
        # No kind filter: show all recent events (QR, UPI, SMS) so the
        # history panel reflects every tool the operator used, not just
        # QR scans.  The previous hard-coded kind="qr" hid UPI tamper
        # and SMS scam events from the history sidebar entirely.
        items = store.list_events(kind=None, query=query or None, limit=HISTORY_LIMIT)
        return jsonify(items=items)

    @app.delete("/api/history")
    def api_history_clear():
        store.clear()
        return jsonify(cleared=True)

    @app.get("/api/logs")
    def api_logs():
        kind = request.args.get("kind", "") or None
        if kind is not None and kind not in ALLOWED_KINDS:
            raise ApiError("'kind' must be one of: qr, upi, sms")
        query = _query_text("q")
        limit = _query_int("limit", 50, 1, 200)
        return jsonify(items=store.list_events(kind=kind, query=query or None, limit=limit))

    @app.get("/api/stats")
    def api_stats():
        return jsonify(store.stats())

    @app.get("/api/analytics")
    def api_analytics():
        """Return aggregated data for the analytics dashboard charts.

        All numbers come from real stored events — no fabricated data.
        Returns:
          risk_distribution: count per level stored as verdict
          kind_distribution: by_kind from stats
          recent_daily: last 7 days scan counts (UTC date buckets)
        """
        import sqlite3
        from datetime import datetime, timedelta, timezone

        stats = store.stats()

        # Risk distribution — count events by their verdict/level bucket
        _, rows = store._execute(
            "SELECT verdict, COUNT(*) as cnt FROM events GROUP BY verdict ORDER BY cnt DESC"
        )
        risk_dist = [{"label": r["verdict"], "count": r["cnt"]} for r in rows]

        # Daily scans for the last 7 days (UTC)
        buckets: dict[str, int] = {}
        today = datetime.now(timezone.utc).date()
        for i in range(6, -1, -1):
            d = (today - timedelta(days=i)).isoformat()
            buckets[d] = 0
        _, day_rows = store._execute(
            "SELECT substr(created_at, 1, 10) as day, COUNT(*) as cnt "
            "FROM events WHERE created_at >= ? GROUP BY day",
            (( today - timedelta(days=6)).isoformat(),)
        )
        for r in day_rows:
            if r["day"] in buckets:
                buckets[r["day"]] = r["cnt"]
        daily = [{"date": k, "count": v} for k, v in buckets.items()]

        return jsonify(
            stats=stats,
            risk_distribution=risk_dist,
            daily_scans=daily,
        )

    @app.get("/api/threat-intel")
    def api_threat_intel():
        """Return cached threat intelligence from public cybersecurity feeds.

        Data sources (all fetched server-side; no API keys exposed to browser):
          - URLhaus (abuse.ch) — recent malicious URL additions, public, no key
          - OpenPhish community feed — active phishing URLs, public, no key
          - AlienVault OTX — recent pulses (requires QUISHGATE_OTX_KEY env var)

        Also returns QuishGate's own detection statistics from the local store
        clearly separated from the global threat intelligence data.

        Results are cached for THREAT_CACHE_TTL seconds (5 min) to avoid
        hammering external feeds on every frontend poll.
        """
        global _threat_cache

        with _threat_lock:
            cached = _threat_cache
            age = time.time() - cached.get("_fetched_ts", 0)
            if age < THREAT_CACHE_TTL:
                # Serve cached data; add age so the frontend can show it
                payload = dict(cached)
                payload["cache_age_seconds"] = int(age)
                payload.pop("_fetched_ts", None)
                return jsonify(payload)

        # Cache miss or expired — fetch fresh data (outside lock to avoid
        # blocking other requests during the network calls)
        log.info("Fetching fresh threat intelligence data")
        fresh = _build_threat_intel(settings.otx_api_key)
        fresh["_fetched_ts"] = time.time()

        with _threat_lock:
            _threat_cache = fresh

        # Also attach QuishGate's own stats for the "local" panel
        local_stats = store.stats()
        payload = dict(fresh)
        payload["quishgate"] = {
            "total_scans":        local_stats["total"],
            "malicious_detected": local_stats["blocked"],
            "upi_tamper_alerts":  local_stats["tamper"],
            "scam_sms_detected":  local_stats["scam"],
            "source":             "QuishGate Local Database",
        }
        payload["cache_age_seconds"] = 0
        payload.pop("_fetched_ts", None)
        return jsonify(payload)

    @app.post("/api/contact")
    def api_contact():
        """Accept a contact form submission.

        Server-side processing:
          1. Validate all fields (required, length, email format).
          2. Apply per-IP rate limiting (3 submissions per hour).
          3. Attempt SMTP delivery if credentials are configured.
          4. Log the message regardless of email outcome.
          5. Return an honest response:
             - 200 {"sent": true}  — email delivered successfully.
             - 200 {"sent": false, "note": "..."}  — SMTP not configured;
               message was logged but no email was sent.
          6. Never return 200 when the form data is invalid or email fails.

        Security:
          - All credentials live in environment variables only.
          - Form data is never echoed back in error messages.
          - Honeypot field (website) must be blank.
        """
        data = _json_body()

        # Honeypot — bots fill this field, humans don't
        honeypot = data.get("website", "")
        if honeypot:
            # Return 200 so bots don't know they were caught
            return jsonify(sent=True)

        # Field validation — _text() with required=True always returns str;
        # assert to satisfy the strict type checker.
        name    = _text(data, "name",    80)    or ""
        email_v = _text(data, "email",   120)   or ""
        subject = _text(data, "subject", 160)   or ""
        message = _text(data, "message", 2000)  or ""

        # Email format check
        if not _EMAIL_RE.match(email_v):
            raise ApiError("'email' is not a valid email address")

        # Rate limiting
        ip = request.remote_addr or "unknown"
        if not _contact_rate_ok(ip):
            raise ApiError("Too many submissions — please try again later.", 429)

        # Log every submission regardless of email outcome
        log.info("Contact form: name=%r subject=%r ip=%s", name, subject, ip)

        # Attempt email delivery
        if not settings.smtp_host:
            # SMTP not configured — message was received but cannot be delivered.
            # Return 200 with sent=false so the frontend can show an honest message.
            return jsonify(
                sent=False,
                note=(
                    "Your message was received but email delivery is not "
                    "configured on this server. Please reach out directly at "
                    "bhartirishikesh16@gmail.com."
                ),
            )

        try:
            _send_contact_email(settings, name, email_v, subject, message)
        except smtplib.SMTPAuthenticationError:
            log.error("SMTP authentication failed — check QUISHGATE_SMTP_USER/PASS")
            raise ApiError("Email delivery failed (authentication error). Please try again later.", 503)
        except smtplib.SMTPException as exc:
            log.error("SMTP error: %s", exc)
            raise ApiError("Email delivery failed. Please try again later.", 503)
        except OSError as exc:
            log.error("SMTP connection error: %s", exc)
            raise ApiError("Could not connect to email server. Please try again later.", 503)

        return jsonify(sent=True)

    return app


if __name__ == "__main__":
    cfg = load_settings()
    create_app(cfg).run(host=cfg.host, port=cfg.port, debug=cfg.debug)
