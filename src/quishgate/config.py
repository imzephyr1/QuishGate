"""Runtime configuration loaded from environment variables.

Why: settings live outside the code so no secrets or host-specific values
are committed. Defaults are safe: loopback-only bind, debug off, and a local
database file under data/ (git-ignored).
"""
import os
from dataclasses import dataclass


def _int_env(name: str, default: int) -> int:
    raw = os.environ.get(name, str(default))
    try:
        return int(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer, got {raw!r}") from exc


@dataclass(frozen=True)
class Settings:
    host: str
    port: int
    max_payload_length: int
    max_sms_length: int
    debug: bool
    db_path: str
    # Optional: AlienVault OTX API key for threat intelligence.
    # Set QUISHGATE_OTX_KEY in the environment; leave empty to skip OTX.
    # Defaulted to "" so existing test fixtures that build Settings directly
    # do not need to be updated — they simply get no OTX integration.
    otx_api_key: str = ""
    # Optional SMTP configuration for the Contact Me form.
    # If smtp_host is empty, the endpoint still validates and logs the message
    # but returns a clear "email not configured" error rather than silently
    # pretending it was sent.  All fields default to "" so tests are unaffected.
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_to: str = ""       # destination address (developer's inbox)
    smtp_from: str = ""     # sender envelope address (can equal smtp_user)


def load_settings() -> Settings:
    return Settings(
        host=os.environ.get("QUISHGATE_HOST", "127.0.0.1"),
        port=_int_env("QUISHGATE_PORT", 8080),
        max_payload_length=_int_env("QUISHGATE_MAX_PAYLOAD", 2048),
        max_sms_length=_int_env("QUISHGATE_MAX_SMS", 1000),
        debug=os.environ.get("QUISHGATE_DEBUG", "0") == "1",
        db_path=os.environ.get("QUISHGATE_DB", "data/quishgate.db"),
        otx_api_key=os.environ.get("QUISHGATE_OTX_KEY", ""),
        smtp_host=os.environ.get("QUISHGATE_SMTP_HOST", ""),
        smtp_port=_int_env("QUISHGATE_SMTP_PORT", 587),
        smtp_user=os.environ.get("QUISHGATE_SMTP_USER", ""),
        smtp_password=os.environ.get("QUISHGATE_SMTP_PASS", ""),
        smtp_to=os.environ.get("QUISHGATE_SMTP_TO", "bhartirishikesh16@gmail.com"),
        smtp_from=os.environ.get("QUISHGATE_SMTP_FROM", ""),
    )
