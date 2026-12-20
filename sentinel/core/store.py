"""Evidence store: SQLite-backed findings (deduplicated) + audit log."""
from __future__ import annotations

import json
import os
import sqlite3
import threading
from datetime import datetime, timezone

from sentinel.core.models import Finding, Severity

_SCHEMA = """
CREATE TABLE IF NOT EXISTS findings (
    fingerprint TEXT PRIMARY KEY,
    id TEXT NOT NULL,
    tool TEXT NOT NULL,
    target TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    evidence TEXT NOT NULL DEFAULT '',
    refs TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    tool TEXT NOT NULL,
    target TEXT NOT NULL DEFAULT '',
    argv_hash TEXT NOT NULL DEFAULT '',
    ok INTEGER NOT NULL,
    detail TEXT NOT NULL DEFAULT ''
);
"""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class EvidenceStore:
    """Findings deduplicated by fingerprint, plus an append-only audit log."""

    def __init__(self, path: str = ":memory:"):
        self.path = path
        if path != ":memory:":
            parent = os.path.dirname(os.path.abspath(path))
            os.makedirs(parent, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(_SCHEMA)
            self._conn.commit()

    # -- findings ---------------------------------------------------------

    def add_finding(self, finding: Finding) -> bool:
        """Store a finding. Returns False if its fingerprint already exists."""
        with self._lock:
            cur = self._conn.execute(
                "INSERT OR IGNORE INTO findings "
                "(fingerprint, id, tool, target, title, severity, description, "
                "evidence, refs, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    finding.fingerprint,
                    finding.id,
                    finding.tool,
                    finding.target,
                    finding.title,
                    Severity.coerce(finding.severity).value,
                    finding.description or "",
                    finding.evidence or "",
                    json.dumps(list(finding.references or [])),
                    finding.created_at,
                ),
            )
            self._conn.commit()
            return cur.rowcount == 1

    def add_findings(self, findings) -> int:
        """Store many findings; returns how many were newly added."""
        return sum(1 for f in findings or [] if self.add_finding(f))

    def findings(self, target: str | None = None, severity=None) -> list:
        clauses, args = [], []
        if target is not None:
            clauses.append("target = ?")
            args.append(str(target))
        if severity is not None:
            value = severity.value if isinstance(severity, Severity) else str(severity).lower()
            if value not in {s.value for s in Severity}:
                raise ValueError(f"unknown severity: {severity!r}")
            clauses.append("severity = ?")
            args.append(value)
        sql = "SELECT * FROM findings"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY rowid"
        with self._lock:
            rows = self._conn.execute(sql, args).fetchall()
        return [self._row_to_finding(row) for row in rows]

    @staticmethod
    def _row_to_finding(row) -> Finding:
        try:
            refs = json.loads(row["refs"] or "[]")
        except (ValueError, TypeError):
            refs = []
        return Finding(
            tool=row["tool"],
            target=row["target"],
            title=row["title"],
            severity=row["severity"],
            description=row["description"],
            evidence=row["evidence"],
            references=refs,
            id=row["id"],
            created_at=row["created_at"],
        )

    # -- audit ------------------------------------------------------------

    def audit(self, tool: str, target: str, argv_hash: str, ok: bool,
              detail: str = "") -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO audit (ts, tool, target, argv_hash, ok, detail) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (_now(), str(tool), str(target or ""), str(argv_hash or ""),
                 1 if ok else 0, str(detail or "")),
            )
            self._conn.commit()

    def audit_log(self) -> list:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM audit ORDER BY id").fetchall()
        return [
            {
                "id": row["id"],
                "ts": row["ts"],
                "tool": row["tool"],
                "target": row["target"],
                "argv_hash": row["argv_hash"],
                "ok": bool(row["ok"]),
                "detail": row["detail"],
            }
            for row in rows
        ]

    # -- summary / lifecycle ----------------------------------------------

    def summary(self) -> dict:
        by_severity = {s.value: 0 for s in Severity}
        by_tool: dict[str, int] = {}
        with self._lock:
            for row in self._conn.execute(
                    "SELECT severity, COUNT(*) AS n FROM findings GROUP BY severity"):
                by_severity[row["severity"]] = row["n"]
            for row in self._conn.execute(
                    "SELECT tool, COUNT(*) AS n FROM findings GROUP BY tool"):
                by_tool[row["tool"]] = row["n"]
            total = self._conn.execute("SELECT COUNT(*) AS n FROM findings").fetchone()["n"]
        return {"total": total, "by_severity": by_severity, "by_tool": by_tool}

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    def __enter__(self) -> "EvidenceStore":
        return self

    def __exit__(self, *exc) -> None:
        self.close()
