"""Local SQLite event store for scans and checks.

Why: the dashboard needs history that survives a page refresh. We use the
standard library's sqlite3 with parameterised queries only (no string-built
values), a hard retention cap so the file cannot grow without bound, and
masking of digit runs in bank SMS text so account numbers are not stored.

Threading: each EventStore holds a single persistent connection opened with
check_same_thread=False.  A re-entrant lock serialises every call so that
the INSERT → retention-DELETE pair is always atomic on the Python side, and
SQLite's journal/WAL handles durability on the OS side.  Opening a new
connection per call (the previous pattern) would race: two threads could
each INSERT before either ran the DELETE, breaking the RETENTION cap.
"""
from __future__ import annotations

import re
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path

RETENTION = 200          # total events kept on disk
HISTORY_LIMIT = 25       # QR scans shown in the history panel
# BLOCKING_VERDICTS contains both explicit verdict strings (BLOCKED,
# SCAM_LIKELY, MISMATCH) and the QR risk-level strings (HIGH, CRITICAL)
# because /api/analyze stores result.level as the verdict column.
BLOCKING_VERDICTS = {"BLOCKED", "HIGH", "CRITICAL", "SCAM_LIKELY", "MISMATCH"}
_DIGIT_RUN = re.compile(r"\d{6,}")

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('qr', 'upi', 'sms')),
    payload_type TEXT NOT NULL,
    score INTEGER,
    verdict TEXT NOT NULL,
    summary TEXT NOT NULL,
    content TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_id ON events(id);
"""


def mask_sensitive(text: str) -> str:
    """Replace runs of 6+ digits (account or card numbers) with asterisks."""
    return _DIGIT_RUN.sub(lambda m: "*" * len(m.group()), text)


def _escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


class EventStore:
    def __init__(self, path: str | Path):
        self._path = str(path)
        # Re-entrant lock: serialises INSERT+DELETE pairs and prevents the
        # retention-cap race that arises when two threads each INSERT before
        # either runs the DELETE.
        self._lock = threading.RLock()
        Path(self._path).parent.mkdir(parents=True, exist_ok=True)
        # Persistent connection; check_same_thread=False is safe because we
        # serialise every access with _lock.
        self._conn = sqlite3.connect(self._path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        # Run DDL inside a transaction so both statements succeed or both fail.
        # executescript() auto-commits; using execute() inside a 'with' block
        # keeps the entire schema creation atomic.
        with self._lock, self._conn:
            for stmt in SCHEMA.strip().split(";"):
                stmt = stmt.strip()
                if stmt:
                    self._conn.execute(stmt)

    def _execute(self, sql: str, params: tuple = ()):
        with self._lock, self._conn:
            cur = self._conn.execute(sql, params)
            # Capture lastrowid and rows while the cursor is still live.
            last_id = cur.lastrowid
            rows = cur.fetchall()
            return last_id, rows

    def record(self, kind: str, payload_type: str, score: int | None,
               verdict: str, summary: str, content: str) -> int:
        # SMS text is masked before storage; QR/UPI payloads stay intact so
        # the history panel can re-run them exactly.
        stored = mask_sensitive(content) if kind == "sms" else content
        stored = stored[:1000]
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        # INSERT and retention DELETE run inside the same lock acquisition so
        # no other writer can slip in between them.
        with self._lock, self._conn:
            cur = self._conn.execute(
                "INSERT INTO events "
                "(created_at, kind, payload_type, score, verdict, summary, content) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (now, kind, payload_type, score, verdict, summary[:200], stored),
            )
            new_id = cur.lastrowid
            self._conn.execute(
                "DELETE FROM events "
                "WHERE id NOT IN (SELECT id FROM events ORDER BY id DESC LIMIT ?)",
                (RETENTION,),
            )
        return int(new_id)

    def list_events(self, kind: str | None = None, query: str | None = None,
                    limit: int = HISTORY_LIMIT) -> list[dict]:
        # Only fixed SQL fragments are concatenated; every user value is a
        # bound parameter.
        clauses: list[str] = []
        params: list = []
        if kind:
            clauses.append("kind = ?")
            params.append(kind)
        if query:
            like = f"%{_escape_like(query)}%"
            clauses.append("(content LIKE ? ESCAPE '\\' OR summary LIKE ? ESCAPE '\\' "
                           "OR verdict LIKE ? ESCAPE '\\')")
            params.extend([like, like, like])
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        params.append(int(limit))
        _, rows = self._execute(
            f"SELECT * FROM events {where} ORDER BY id DESC LIMIT ?", tuple(params)
        )
        return [dict(r) for r in rows]

    def stats(self) -> dict:
        # Use SQL aggregation instead of fetching all rows into Python and
        # iterating them three times.  CASE expressions are evaluated once per
        # row by SQLite — O(n) in one pass, no Python-side fan-out.
        _, rows = self._execute(
            "SELECT "
            "  COUNT(*) AS total, "
            "  SUM(CASE WHEN verdict IN ('BLOCKED','HIGH','CRITICAL','SCAM_LIKELY','MISMATCH') THEN 1 ELSE 0 END) AS blocked, "
            "  SUM(CASE WHEN kind='upi' AND verdict='BLOCKED' THEN 1 ELSE 0 END) AS tamper, "
            "  SUM(CASE WHEN verdict='SCAM_LIKELY' THEN 1 ELSE 0 END) AS scam, "
            "  SUM(CASE WHEN kind='qr'  THEN 1 ELSE 0 END) AS by_qr, "
            "  SUM(CASE WHEN kind='upi' THEN 1 ELSE 0 END) AS by_upi, "
            "  SUM(CASE WHEN kind='sms' THEN 1 ELSE 0 END) AS by_sms "
            "FROM events"
        )
        r = rows[0]
        return {
            "total":   r["total"]   or 0,
            "blocked": r["blocked"] or 0,
            "tamper":  r["tamper"]  or 0,
            "scam":    r["scam"]    or 0,
            "by_kind": {"qr": r["by_qr"] or 0,
                        "upi": r["by_upi"] or 0,
                        "sms": r["by_sms"] or 0},
        }

    def clear(self) -> None:
        self._execute("DELETE FROM events")
