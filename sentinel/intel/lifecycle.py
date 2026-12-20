"""Finding lifecycle store: status transitions with audit history.

SQLite-backed (own tables ``intel_lifecycle`` /
``intel_lifecycle_history``; safe to point at the same database file as
the core EvidenceStore, or a separate one). Transitions are validated
against :data:`ALLOWED_TRANSITIONS`; every accepted transition is
recorded in the history table with actor, note and timestamp.

Lifecycle graph::

    new       -> triaged, confirmed, false_positive, accepted
    triaged   -> confirmed, false_positive, accepted, remediated
    confirmed -> remediated, accepted, false_positive, triaged
    false_positive -> triaged, new          (reopen)
    accepted  -> triaged, confirmed, remediated
    remediated -> triaged, confirmed        (regression / reopen)

Same-status "transitions" and anything outside the graph raise
:class:`InvalidTransitionError`. A finding must be triaged (or
confirmed) before it can be marked remediated -- ``new -> remediated``
is deliberately invalid so fixes get a recorded assessment first.
"""
from __future__ import annotations

import os
import sqlite3
import threading
from datetime import datetime, timezone

from sentinel.intel.models import FindingStatus

__all__ = ["FindingLifecycle", "InvalidTransitionError", "ALLOWED_TRANSITIONS"]


class InvalidTransitionError(ValueError):
    """Raised when a lifecycle status transition is not allowed."""


ALLOWED_TRANSITIONS = {
    FindingStatus.NEW: {
        FindingStatus.TRIAGED, FindingStatus.CONFIRMED,
        FindingStatus.FALSE_POSITIVE, FindingStatus.ACCEPTED,
    },
    FindingStatus.TRIAGED: {
        FindingStatus.CONFIRMED, FindingStatus.FALSE_POSITIVE,
        FindingStatus.ACCEPTED, FindingStatus.REMEDIATED,
    },
    FindingStatus.CONFIRMED: {
        FindingStatus.REMEDIATED, FindingStatus.ACCEPTED,
        FindingStatus.FALSE_POSITIVE, FindingStatus.TRIAGED,
    },
    FindingStatus.FALSE_POSITIVE: {
        FindingStatus.TRIAGED, FindingStatus.NEW,
    },
    FindingStatus.ACCEPTED: {
        FindingStatus.TRIAGED, FindingStatus.CONFIRMED,
        FindingStatus.REMEDIATED,
    },
    FindingStatus.REMEDIATED: {
        FindingStatus.TRIAGED, FindingStatus.CONFIRMED,
    },
}

_SCHEMA = """
CREATE TABLE IF NOT EXISTS intel_lifecycle (
    finding_id TEXT PRIMARY KEY,
    asset TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'new',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS intel_lifecycle_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id TEXT NOT NULL,
    from_status TEXT NOT NULL DEFAULT '',
    to_status TEXT NOT NULL,
    actor TEXT NOT NULL DEFAULT '',
    note TEXT NOT NULL DEFAULT '',
    ts TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_intel_lifecycle_status
    ON intel_lifecycle(status);
CREATE INDEX IF NOT EXISTS idx_intel_lifecycle_asset
    ON intel_lifecycle(asset);
CREATE INDEX IF NOT EXISTS idx_intel_history_finding
    ON intel_lifecycle_history(finding_id);
"""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _coerce_status(value) -> FindingStatus:
    try:
        return FindingStatus.coerce(value)
    except ValueError:
        raise ValueError(f"unknown finding status: {value!r}") from None


class FindingLifecycle:
    """Status tracking for enriched findings, with full audit history."""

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

    # -- registration ---------------------------------------------------------

    def register(self, finding, asset: str = "", title: str = "",
                 status=FindingStatus.NEW) -> bool:
        """Register a finding id / Finding / EnrichedFinding.

        Returns True when newly registered, False when the finding id
        already exists (existing status/history are left untouched).
        Registration itself is recorded in the history table.
        """
        finding_id, asset, title = self._identify(finding, asset, title)
        status = _coerce_status(status)
        now = _now()
        with self._lock:
            cur = self._conn.execute(
                "INSERT OR IGNORE INTO intel_lifecycle "
                "(finding_id, asset, title, status, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (finding_id, asset, title, status.value, now, now))
            if cur.rowcount != 1:
                self._conn.commit()
                return False
            self._conn.execute(
                "INSERT INTO intel_lifecycle_history "
                "(finding_id, from_status, to_status, actor, note, ts) "
                "VALUES (?, '', ?, '', 'registered', ?)",
                (finding_id, status.value, now))
            self._conn.commit()
            return True

    def register_many(self, findings) -> int:
        """Register many findings; returns how many were newly added."""
        return sum(1 for f in findings or [] if self.register(f))

    @staticmethod
    def _identify(finding, asset, title):
        if isinstance(finding, str):
            finding_id = finding
        elif isinstance(finding, dict):
            finding_id = finding.get("id") or (
                finding.get("finding") or {}).get("id")
            asset = asset or finding.get("affected_asset") or \
                finding.get("target") or ""
            title = title or finding.get("title") or ""
        else:  # Finding or EnrichedFinding
            finding_id = getattr(finding, "id", None)
            asset = asset or getattr(finding, "affected_asset", "") or \
                getattr(finding, "target", "")
            title = title or getattr(finding, "title", "")
        if not finding_id:
            raise ValueError("finding has no id to register")
        return str(finding_id), str(asset or ""), str(title or "")

    # -- transitions ------------------------------------------------------------

    def transition(self, finding_id, to_status, actor: str = "",
                   note: str = "") -> dict:
        """Move ``finding_id`` to ``to_status``; returns the updated row.

        Raises KeyError for an unregistered finding, ValueError for an
        unknown status string and InvalidTransitionError for a
        transition outside the allowed graph.
        """
        finding_id = str(finding_id)
        target = _coerce_status(to_status)
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM intel_lifecycle WHERE finding_id = ?",
                (finding_id,)).fetchone()
            if row is None:
                raise KeyError(f"unregistered finding: {finding_id}")
            current = FindingStatus(row["status"])
            if target not in ALLOWED_TRANSITIONS[current]:
                allowed = ", ".join(sorted(
                    s.value for s in ALLOWED_TRANSITIONS[current]))
                raise InvalidTransitionError(
                    f"invalid transition {current.value} -> {target.value} "
                    f"for finding {finding_id} (allowed: {allowed})")
            now = _now()
            self._conn.execute(
                "UPDATE intel_lifecycle SET status = ?, updated_at = ? "
                "WHERE finding_id = ?",
                (target.value, now, finding_id))
            self._conn.execute(
                "INSERT INTO intel_lifecycle_history "
                "(finding_id, from_status, to_status, actor, note, ts) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (finding_id, current.value, target.value,
                 str(actor or ""), str(note or ""), now))
            self._conn.commit()
            row = self._conn.execute(
                "SELECT * FROM intel_lifecycle WHERE finding_id = ?",
                (finding_id,)).fetchone()
        return self._row_to_dict(row)

    # -- queries ------------------------------------------------------------------

    def get(self, finding_id):
        """Lifecycle row dict for ``finding_id``, or None."""
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM intel_lifecycle WHERE finding_id = ?",
                (str(finding_id),)).fetchone()
        return self._row_to_dict(row) if row is not None else None

    def status_of(self, finding_id):
        """Current FindingStatus, or None when unregistered."""
        row = self.get(finding_id)
        return FindingStatus(row["status"]) if row else None

    def query(self, status=None, asset=None) -> list:
        """Rows filtered by status and/or asset (exact match)."""
        clauses, args = [], []
        if status is not None:
            clauses.append("status = ?")
            args.append(_coerce_status(status).value)
        if asset is not None:
            clauses.append("asset = ?")
            args.append(str(asset))
        sql = "SELECT * FROM intel_lifecycle"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY created_at, finding_id"
        with self._lock:
            rows = self._conn.execute(sql, args).fetchall()
        return [self._row_to_dict(row) for row in rows]

    def history(self, finding_id) -> list:
        """Audit history for a finding, oldest first."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM intel_lifecycle_history "
                "WHERE finding_id = ? ORDER BY id",
                (str(finding_id),)).fetchall()
        return [{
            "id": row["id"],
            "finding_id": row["finding_id"],
            "from_status": row["from_status"],
            "to_status": row["to_status"],
            "actor": row["actor"],
            "note": row["note"],
            "ts": row["ts"],
        } for row in rows]

    def sync_enriched(self, enriched) -> dict:
        """Register enriched findings; return ``{id: FindingStatus}``.

        Existing rows keep their status/history (a remediated finding
        that reappears in a rescan stays remediated until an operator
        reopens it through the validated transition graph).
        """
        self.register_many(enriched)
        return {item.id: self.status_of(item.id)
                for item in enriched or []}

    def remediation_queue(self) -> list:
        """Open lifecycle rows needing action, oldest first.

        Excludes remediated and false-positive findings.
        """
        rows = [row for row in self.query()
                if row["status"] not in ("remediated", "false_positive")]
        order = {"confirmed": 0, "triaged": 1, "new": 2, "accepted": 3}
        return sorted(rows, key=lambda r: (
            order.get(r["status"], 4), r["created_at"], r["finding_id"]))

    def summary(self) -> dict:
        """``{total, by_status: {status: count for every status}}``."""
        by_status = {s.value: 0 for s in FindingStatus}
        with self._lock:
            for row in self._conn.execute(
                    "SELECT status, COUNT(*) AS n FROM intel_lifecycle "
                    "GROUP BY status"):
                by_status[row["status"]] = row["n"]
        return {"total": sum(by_status.values()), "by_status": by_status}

    @staticmethod
    def _row_to_dict(row) -> dict:
        return {
            "finding_id": row["finding_id"],
            "asset": row["asset"],
            "title": row["title"],
            "status": row["status"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    # -- lifecycle of the store itself -------------------------------------------

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    def __enter__(self) -> "FindingLifecycle":
        return self

    def __exit__(self, *exc) -> None:
        self.close()
