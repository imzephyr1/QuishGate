"""Heuristic QR payload classifier and 0-100 risk scorer.

Design: each rule is a small, named check that adds points and a plain-English
finding. Transparency beats cleverness: a user or evaluator can see exactly why
a score is what it is. Nothing here fetches URLs or executes payloads.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import asdict, dataclass, field
from urllib.parse import parse_qsl, urlsplit

from .upi import parse_upi, is_valid_vpa, normalize_amount
from .sms import SCAM_KEYWORDS

MAX_SCORE = 100
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
              "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at"}
SUSPICIOUS_TLDS = {"tk", "ml", "ga", "cf", "gq", "xyz", "zip", "top", "click", "country", "work", "rest"}
# Brand token -> domains the brand legitimately uses. A brand token appearing
# in a host that is not under one of these domains is a lookalike.
BRANDS = {
    "sbi": ("sbi.co.in", "onlinesbi.sbi", "onlinesbi.co.in"),
    "hdfc": ("hdfcbank.com",),
    "icici": ("icicibank.com",),
    "axis": ("axisbank.com",),
    "paytm": ("paytm.com",),
    "phonepe": ("phonepe.com",),
    "paypal": ("paypal.com",),
    "amazon": ("amazon.in", "amazon.com"),
    "irctc": ("irctc.co.in",),
}
PHISH_KEYWORDS = ("login", "verify", "secure", "update", "account", "kyc",
                  "signin", "suspend", "otp", "unlock", "refund")
REDIRECT_PARAMS = {"redirect", "redirect_uri", "url", "next", "return",
                   "returnurl", "goto", "continue", "dest"}
BARE_DOMAIN_RE = re.compile(r"^(?:[a-z0-9-]+\.)+[a-z]{2,}(?::\d+)?(?:/\S*)?$")
EMBEDDED_URL_RE = re.compile(r"https?://[^\s]+", re.I)


@dataclass
class Finding:
    code: str
    severity: str  # info | warn | danger
    points: int
    message: str


@dataclass
class Analysis:
    payload_type: str
    score: int
    level: str
    action: str
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "payload_type": self.payload_type,
            "score": self.score,
            "level": self.level,
            "action": self.action,
            "findings": [asdict(f) for f in self.findings],
        }


def _add(findings: list[Finding], code: str, severity: str, points: int, message: str) -> None:
    findings.append(Finding(code, severity, points, message))


def level_for(score: int) -> str:
    # Thresholds: CRITICAL ≥75, HIGH ≥50, MEDIUM ≥25, LOW ≥1, SAFE = 0
    # Keep in sync with SCORE_THRESHOLDS and frontend RISK_THRESHOLDS.
    if score >= 75:
        return "CRITICAL"
    if score >= 50:
        return "HIGH"
    if score >= 25:
        return "MEDIUM"
    if score >= 1:
        return "LOW"
    return "SAFE"


# Risk thresholds — these must match the frontend RISK_THRESHOLDS constant in app.js
SCORE_THRESHOLDS = {"CRITICAL": 75, "HIGH": 50, "MEDIUM": 25, "LOW": 0}
ACTION_FOR_LEVEL = {"SAFE": "SAFE", "LOW": "SAFE", "MEDIUM": "REVIEW",
                    "HIGH": "BLOCKED", "CRITICAL": "BLOCKED"}


# Dangerous schemes that must never be followed
DANGEROUS_SCHEMES = {"javascript", "vbscript", "data", "file", "blob"}


def detect_type(payload: str) -> str:
    low = payload.lower()
    # Reject dangerous URI schemes early — classify as "dangerous" so the
    # risk engine can assign maximum score without trying to parse them.
    scheme = low.split(":")[0] if ":" in low else ""
    if scheme in DANGEROUS_SCHEMES:
        return "dangerous"
    if low.startswith("upi://"):
        return "upi"
    if low.startswith(("http://", "https://")):
        return "url"
    if payload.startswith("WIFI:"):
        return "wifi"
    if low.startswith("begin:vcard"):
        return "vcard"
    if low.startswith(("smsto:", "sms:")):
        return "sms"
    if low.startswith("tel:") or re.fullmatch(r"\+?\d{7,15}", payload):
        return "phone"
    if " " not in payload and BARE_DOMAIN_RE.fullmatch(low):
        return "url"
    return "text"


def _check_url(url: str, findings: list[Finding], explicit_scheme: bool) -> None:
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        port = parts.port
    except ValueError:
        _add(findings, "MALFORMED_URL", "danger", 30,
             "The link is malformed. Malformed structure is a common evasion trick.")
        return
    if not host:
        _add(findings, "NO_HOST", "warn", 15, "The link has no host name.")
        return

    try:
        ipaddress.ip_address(host)
        _add(findings, "RAW_IP_HOST", "danger", 35,
             "The link uses a raw IP address instead of a domain name.")
    except ValueError:
        labels = host.split(".")
        if len(labels) > 4:
            _add(findings, "EXCESSIVE_SUBDOMAINS", "warn", 15,
                 f"The host has {len(labels)} labels, a pattern used to hide the real domain.")

    if any(host == s or host.endswith("." + s) for s in SHORTENERS):
        _add(findings, "SHORTENER", "warn", 25,
             "A link shortener hides the real destination.")

    tld = host.rsplit(".", 1)[-1]
    if "." in host and tld in SUSPICIOUS_TLDS:
        _add(findings, "SUSPICIOUS_TLD", "warn", 20,
             f"The top-level domain .{tld} is common in throwaway phishing sites.")

    if "xn--" in host:
        _add(findings, "PUNYCODE", "danger", 25,
             "The host uses punycode, which can disguise look-alike characters.")

    for brand, allowed in BRANDS.items():
        # Match brand tokens at a label boundary (whole label or label prefix)
        # rather than as an arbitrary substring.  Plain 'brand in host' would
        # match 'axis' inside 'galaxistech.com' or 'amazon' inside
        # 'paramazon.in', generating false positives that erode operator trust.
        # We check whether any dot-separated label of the host starts with the
        # brand token, which catches 'sbi-secure.xyz' (label 'sbi-secure' starts
        # with 'sbi') while ignoring 'galaxistech.com'.
        labels = host.split(".")
        if any(label == brand or label.startswith(brand + "-") or label.startswith(brand + ".") or label.endswith("-" + brand)
               for label in labels):
            if not any(host == a or host.endswith("." + a) for a in allowed):
                _add(findings, "BRAND_IMPERSONATION", "danger", 40,
                     f"The host mentions '{brand}' but is not an official {brand} domain.")
                break

    if "@" in parts.netloc:
        _add(findings, "AT_SYMBOL", "danger", 30,
             "The link contains '@', which can hide the real host behind fake text.")

    if explicit_scheme and parts.scheme == "http":
        _add(findings, "NO_HTTPS", "warn", 15,
             "The link uses plain HTTP, so traffic is not encrypted.")

    # Count percent-encoding in the query string only.  Checking the full URL
    # would flag legitimate hosts like 'https://xn--nxasmq6b.com/' (punycode
    # encoded) or any URL whose path contains encoded slashes, while the actual
    # obfuscation trick is encoding the query parameters to hide redirects or
    # embedded payloads.
    if parts.query.count("%") >= 3:
        _add(findings, "URL_ENCODED", "warn", 10,
             "The link is heavily URL-encoded, which can hide its true content.")

    if port not in (None, 80, 443):
        _add(findings, "UNUSUAL_PORT", "warn", 15, f"The link uses unusual port {port}.")

    redirect_keys = {k.lower() for k, _ in parse_qsl(parts.query, keep_blank_values=True)}
    if redirect_keys & REDIRECT_PARAMS:
        _add(findings, "REDIRECT_PARAM", "warn", 15,
             "The link carries a redirect parameter that can bounce you to another site.")

    lowered = url.lower()
    keywords = [k for k in PHISH_KEYWORDS if k in lowered]
    if keywords:
        _add(findings, "PHISH_KEYWORDS", "warn", min(20, 10 * len(keywords)),
             "Phishing-style words in the link: " + ", ".join(keywords) + ".")


def _check_upi(payload: str, findings: list[Finding]) -> None:
    info = parse_upi(payload)
    if info["action"] not in ("pay", "mandate"):
        _add(findings, "UNUSUAL_UPI_ACTION", "warn", 10,
             f"Unusual UPI action '{info['action']}'.")
    if not info["pa"]:
        _add(findings, "UPI_NO_PAYEE", "danger", 30, "The UPI QR has no payee UPI ID (pa).")
    elif not is_valid_vpa(info["pa"]):
        _add(findings, "INVALID_VPA", "danger", 30,
             "The payee UPI ID does not follow the name@bank format.")
    if not info["pn"]:
        _add(findings, "UPI_NO_PAYEE_NAME", "warn", 10,
             "The UPI QR has no payee name (pn), which makes it harder to verify.")
    if info["am"] and normalize_amount(info["am"]) is None:
        _add(findings, "INVALID_AMOUNT", "warn", 15, "The amount (am) is not a valid number.")
    if info["mode"] == "01":
        _add(findings, "COLLECT_MODE", "danger", 25,
             "This is a collect request (mode=01): it asks you to approve money going out.")
    if info["unknown"]:
        _add(findings, "UNKNOWN_UPI_PARAMS", "warn", min(15, 5 * len(info["unknown"])),
             "Unknown UPI parameters: " + ", ".join(info["unknown"]) + ".")


def _check_wifi(payload: str, findings: list[Finding]) -> None:
    fields = {}
    for part in payload[5:].split(";"):
        if len(part) >= 2 and part[1] == ":":
            fields[part[0].upper()] = part[2:]
    if fields.get("T", "").upper() in ("", "NOPASS"):
        _add(findings, "WIFI_OPEN", "warn", 15,
             "This WiFi QR joins an open network with no password.")
    if fields.get("H", "").lower() == "true":
        _add(findings, "WIFI_HIDDEN", "warn", 10, "This WiFi QR targets a hidden network.")


def _check_text_hints(payload: str, findings: list[Finding], embedded_label: str) -> None:
    hits = [k for k in SCAM_KEYWORDS if k in payload.lower()]
    if len(hits) >= 2:
        _add(findings, "SCAM_WORDING", "danger", 20,
             f"{embedded_label} contains scam-style wording: " + ", ".join(hits) + ".")


def analyze(raw: str) -> Analysis:
    """Classify a payload and score its risk. Raises ValueError on empty input."""
    payload = (raw or "").strip()
    if not payload:
        raise ValueError("Payload is empty")

    ptype = detect_type(payload)
    findings: list[Finding] = []

    if ptype == "dangerous":
        # Dangerous URI schemes (javascript:, data:, vbscript:, file:, blob:)
        # are automatically critical — they can execute code or leak local files.
        scheme = payload.split(":")[0].lower()
        _add(findings, "DANGEROUS_SCHEME", "danger", MAX_SCORE,
             f"The payload uses the '{scheme}:' scheme, which can execute code or "
             f"access local files. This payload is blocked.")
    elif ptype == "upi":
        _check_upi(payload, findings)
    elif ptype == "url":
        explicit = payload.lower().startswith(("http://", "https://"))
        target = payload if explicit else "https://" + payload
        _check_url(target, findings, explicit)
    elif ptype == "wifi":
        _check_wifi(payload, findings)
    elif ptype == "sms":
        _add(findings, "SMS_PREFILL", "warn", 20,
             "This QR pre-fills a text message. Check the recipient and text before sending.")
        _check_text_hints(payload, findings, "The SMS")
    elif ptype == "vcard":
        _add(findings, "CONTACT_CARD", "info", 5, "This is a contact card. Verify it before saving.")
    elif ptype == "phone":
        _add(findings, "PHONE_DIAL", "info", 5, "This QR dials a phone number.")
    else:
        urls = EMBEDDED_URL_RE.findall(payload)[:3]
        if urls:
            _add(findings, "EMBEDDED_LINK", "warn", 10, "Plain text contains a link.")
            for embedded in urls:
                _check_url(embedded, findings, embedded.lower().startswith("http://"))
        _check_text_hints(payload, findings, "The text")
        # Unknown/unclassified payloads are treated as UNVERIFIED rather than safe.
        # SCAM_KEYWORDS is already imported from .sms at the top of this module.
        if not urls and not any(k in payload.lower() for k in SCAM_KEYWORDS):
            _add(findings, "UNVERIFIED_PAYLOAD", "info", 5,
                 "This payload type is unrecognised. Its contents are unverified.")

    score = min(MAX_SCORE, sum(f.points for f in findings))
    level = level_for(score)
    return Analysis(payload_type=ptype, score=score, level=level,
                    action=ACTION_FOR_LEVEL[level], findings=findings)
