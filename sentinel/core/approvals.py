"""Per-action approvals + operator authentication.

Replaces the former global intrusive approval (``SENTINEL_APPROVE_INTRUSIVE=1``
env var / ``--approve-intrusive`` flag turning into an always-true
callback for a whole run) with persistent, single-use approval records
bound to one exact operation:

* Every record carries a unique ID, tool, exact target/subject,
  assessment ID, risk class, operation description, requesting agent,
  operator identity (who decided), created/expires timestamps and a
  status of ``pending`` / ``approved`` / ``rejected`` / ``expired`` /
  ``consumed``.
* The record is bound by a canonical SHA-256 hash of
  tool + target/subject + params + assessment ID. Presenting an
  approval ID for a different tool, target, params or assessment is a
  binding mismatch and is denied (and audit-logged); it does not burn
  the approval.
* Consumption is single-use and atomic: replaying a consumed approval
  is rejected. Expiry is enforced on every access (stale pending /
  approved records are transitioned to ``expired``).
* Approve / reject / consume (and request / expire / mismatch) are
  audit-logged in the ``approval_events`` table in the same
  transaction as the status change, and mirrored best-effort to an
  optional external audit sink (e.g. the evidence store).

Operator authentication is token-based with salted PBKDF2-HMAC-SHA256
hash storage (``hashlib``); plaintext tokens are never stored. An
operator is registered with :meth:`ApprovalStore.register_operator`
(the plaintext token is returned once) or provisioned out-of-band via
``SENTINEL_OPERATOR_TOKEN_HASH`` + ``SENTINEL_OPERATOR_ID``.

Where approvals live: ``$SENTINEL_APPROVAL_DB`` if set, else the
evidence DB when an entrypoint passes one (``--db``), else
``~/.sentinel/approvals.db``. The store connects lazily, so merely
constructing it (every CLI/MCP/dashboard context does) creates no file
until an intrusive operation actually needs approval.

``SENTINEL_APPROVE_INTRUSIVE`` no longer approves anything; entrypoints
call :func:`warn_if_global_approval_env` so a stale setting is loud,
not silently effective.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import sys
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum

__all__ = [
    "ApprovalStatus", "ApprovalRecord", "ApprovalStore",
    "ApprovalError", "ApprovalNotFoundError", "ApprovalExpiredError",
    "BindingMismatchError", "InvalidApprovalTransitionError",
    "OperatorAuthError", "InteractiveApprover",
    "canonical_params", "operation_hash", "subject_from_params",
    "redact_params", "describe_operation", "approval_instructions",
    "hash_operator_token", "verify_operator_token",
    "generate_operator_token", "operator_identity_for_token",
    "default_approval_db_path", "open_approval_store", "default_store",
    "get_store",
    "warn_if_global_approval_env", "RESERVED_PARAM_KEYS",
    "DEFAULT_TTL_SECONDS",
]

DEFAULT_TTL_SECONDS = 900.0  # 15 minutes to decide + retry
RESERVED_PARAM_KEYS = frozenset(
    {"approval_id", "_approval_id", "sentinel_approval_id"})
_SUBJECT_KEYS = (
    "target", "host", "hostname", "url", "domain", "ip", "address",
    "endpoint", "site", "server", "base_url", "username", "email",
    "account", "account_id", "project", "project_id", "organization",
    "repository", "repo", "interface", "device", "path", "file",
)
_SECRET_KEY_RE = re.compile(
    r"password|passwd|secret|token|credential|api[_-]?key|private[_-]?key",
    re.I)
_PBKDF2_ITERATIONS = 120_000
_warned_global_env = False


class ApprovalStatus(str, Enum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXPIRED = "expired"
    CONSUMED = "consumed"


class ApprovalError(Exception):
    """Base class: approval denied; message is operator-facing."""


class ApprovalNotFoundError(ApprovalError):
    pass


class ApprovalExpiredError(ApprovalError):
    pass


class BindingMismatchError(ApprovalError):
    """Approval ID presented for a different operation than approved."""


class InvalidApprovalTransitionError(ApprovalError):
    pass


class OperatorAuthError(ApprovalError):
    pass


# --------------------------------------------------------------------------
# Canonical operation binding
# --------------------------------------------------------------------------

def _canonical_value(value):
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, dict):
        return {str(k): _canonical_value(v)
                for k, v in sorted(value.items(), key=lambda kv: str(kv[0]))}
    if isinstance(value, (list, tuple)):
        return [_canonical_value(v) for v in value]
    # Non-JSON values bind by type + repr so they cannot collide with a
    # plain string of the same text.
    return {"__type__": type(value).__name__, "repr": repr(value)}


def canonical_params(params) -> dict:
    """Params as bound into the hash (reserved approval keys excluded)."""
    if not isinstance(params, dict):
        return {}
    return {str(k): _canonical_value(v) for k, v in params.items()
            if str(k) not in RESERVED_PARAM_KEYS}


def operation_hash(tool, target, params, assessment_id="") -> str:
    """Canonical hash binding tool + exact target/subject + params +
    assessment. Any change to any of them changes the hash."""
    payload = {
        "tool": str(tool or "").strip().lower(),
        "target": "" if target is None else str(target),
        "assessment_id": "" if assessment_id is None else str(assessment_id),
        "params": canonical_params(params),
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"),
                     ensure_ascii=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def subject_from_params(params) -> str:
    """Exact subject for tools whose target is not a host (username,
    email, cloud account/project, repository, interface, local path...).
    The full params are hash-bound regardless; this is the human-facing
    target/subject recorded on the approval."""
    if isinstance(params, dict):
        for key in _SUBJECT_KEYS:
            value = params.get(key)
            if value is not None and str(value).strip():
                return str(value)
    return ""


def redact_params(params) -> dict:
    """Params safe to store/show: secret-looking values replaced by a
    fingerprint. The operation hash still binds the exact values."""
    out = {}
    for key, value in canonical_params(params).items():
        if _SECRET_KEY_RE.search(str(key)) and value not in (None, ""):
            digest = hashlib.sha256(
                json.dumps(value, sort_keys=True).encode()).hexdigest()[:12]
            out[key] = f"[redacted sha256:{digest}]"
        else:
            out[key] = value
    return out


def describe_operation(tool, target, params, risk_class="intrusive",
                       assessment_id="", requesting_agent="") -> str:
    subject = target or subject_from_params(params) or "(no target)"
    text = (f"Run {tool} ({risk_class}) against {subject} "
            f"with params {json.dumps(redact_params(params), sort_keys=True)}")
    if assessment_id:
        text += f" [assessment {assessment_id}]"
    if requesting_agent:
        text += f" [requested by {requesting_agent}]"
    return text


def approval_instructions(approval_id: str) -> str:
    return (f"operator: review with `sentinel approvals show {approval_id}`, "
            f"decide with `sentinel approvals approve {approval_id} "
            f"--operator-token <token>` (or `reject`), then retry the exact "
            f"same operation with approval_id={approval_id}")


# --------------------------------------------------------------------------
# Operator token authentication (hashed storage)
# --------------------------------------------------------------------------

def generate_operator_token() -> str:
    return secrets.token_urlsafe(32)


def hash_operator_token(token: str, *, salt: bytes | None = None,
                        iterations: int = _PBKDF2_ITERATIONS) -> str:
    """Salted PBKDF2-HMAC-SHA256 hash, self-describing storage format."""
    if not token or not isinstance(token, str):
        raise OperatorAuthError("operator token must be a non-empty string")
    salt = salt if salt is not None else secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", token.encode("utf-8"), salt,
                                 int(iterations))
    return (f"sentinel-op-v1${int(iterations)}${salt.hex()}${digest.hex()}")


def verify_operator_token(token, stored_hash) -> bool:
    """Constant-time verification against a stored hash. Never raises."""
    if not token or not isinstance(token, str) or not stored_hash:
        return False
    try:
        scheme, iterations, salt_hex, digest_hex = str(stored_hash).split("$")
        if scheme != "sentinel-op-v1":
            return False
        candidate = hashlib.pbkdf2_hmac(
            "sha256", token.encode("utf-8"), bytes.fromhex(salt_hex),
            int(iterations))
        return hmac.compare_digest(candidate.hex(), digest_hex)
    except (ValueError, TypeError):
        return False


# --------------------------------------------------------------------------
# Records + store
# --------------------------------------------------------------------------

@dataclass
class ApprovalRecord:
    id: str
    tool: str
    target: str
    assessment_id: str
    risk_class: str
    operation: str
    operation_hash: str
    params: dict = field(default_factory=dict)  # redacted copy
    requesting_agent: str = ""
    operator_identity: str | None = None
    status: str = ApprovalStatus.PENDING.value
    created_at: str = ""
    expires_at: str = ""
    decided_at: str | None = None
    consumed_at: str | None = None
    decision_note: str = ""

    @property
    def subject(self) -> str:
        return self.target

    def to_dict(self) -> dict:
        return {
            "id": self.id, "tool": self.tool, "target": self.target,
            "subject": self.target, "assessment_id": self.assessment_id,
            "risk_class": self.risk_class, "operation": self.operation,
            "operation_hash": self.operation_hash, "params": self.params,
            "requesting_agent": self.requesting_agent,
            "operator_identity": self.operator_identity,
            "status": self.status, "created_at": self.created_at,
            "expires_at": self.expires_at, "decided_at": self.decided_at,
            "consumed_at": self.consumed_at,
            "decision_note": self.decision_note,
        }


_SCHEMA = """
CREATE TABLE IF NOT EXISTS approvals (
    id TEXT PRIMARY KEY,
    tool TEXT NOT NULL,
    target TEXT NOT NULL DEFAULT '',
    assessment_id TEXT NOT NULL DEFAULT '',
    risk_class TEXT NOT NULL DEFAULT 'intrusive',
    operation TEXT NOT NULL DEFAULT '',
    operation_hash TEXT NOT NULL,
    params_json TEXT NOT NULL DEFAULT '{}',
    requesting_agent TEXT NOT NULL DEFAULT '',
    operator_identity TEXT,
    status TEXT NOT NULL DEFAULT 'pending',
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    expires_epoch REAL NOT NULL,
    decided_at TEXT,
    consumed_at TEXT,
    decision_note TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_approvals_hash ON approvals(operation_hash);
CREATE INDEX IF NOT EXISTS idx_approvals_status ON approvals(status);
CREATE TABLE IF NOT EXISTS approval_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    approval_id TEXT NOT NULL,
    event TEXT NOT NULL,
    actor TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS operators (
    identity TEXT PRIMARY KEY,
    token_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
);
"""


def _iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat()


def default_approval_db_path() -> str:
    env = os.environ.get("SENTINEL_APPROVAL_DB")
    if env:
        return env
    return os.path.join(os.path.expanduser("~"), ".sentinel",
                        "approvals.db")


def _env_ttl() -> float:
    raw = os.environ.get("SENTINEL_APPROVAL_TTL_SECONDS")
    try:
        value = float(raw) if raw else DEFAULT_TTL_SECONDS
    except ValueError:
        return DEFAULT_TTL_SECONDS
    return value if value > 0 else DEFAULT_TTL_SECONDS


class ApprovalStore:
    """SQLite-backed approval records + operator registry.

    ``path=None`` uses :func:`default_approval_db_path`; pass
    ``":memory:"`` for tests. Connection is lazy: no file is created
    until first use. ``audit_sink`` may be a callable taking one dict
    event or an object with ``audit(tool, target, argv_hash, ok,
    detail)`` (e.g. ``EvidenceStore``); mirroring is best-effort, the
    authoritative audit trail is ``approval_events`` in this DB,
    written in the same transaction as each status change.
    ``now_fn`` is injectable for expiry tests.
    """

    def __init__(self, path=None, audit_sink=None, ttl_seconds=None,
                 now_fn=None):
        self.path = default_approval_db_path() if path is None else str(path)
        self.audit_sink = audit_sink
        self.ttl_seconds = (_env_ttl() if ttl_seconds is None
                            else float(ttl_seconds))
        self._now_fn = now_fn or time.time
        self._lock = threading.RLock()
        self._conn = None

    # -- plumbing ---------------------------------------------------------

    def _connect(self):
        if self._conn is None:
            if self.path != ":memory:":
                parent = os.path.dirname(os.path.abspath(self.path))
                os.makedirs(parent, exist_ok=True)
            conn = sqlite3.connect(self.path, check_same_thread=False,
                                   timeout=10.0, isolation_level=None)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA busy_timeout=5000")
            if self.path != ":memory:":
                try:
                    conn.execute("PRAGMA journal_mode=WAL")
                except sqlite3.Error:
                    pass
            conn.executescript(_SCHEMA)
            self._conn = conn
        return self._conn

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def _now(self) -> float:
        return float(self._now_fn())

    @staticmethod
    def _row_to_record(row) -> ApprovalRecord:
        try:
            params = json.loads(row["params_json"] or "{}")
        except (ValueError, TypeError):
            params = {}
        return ApprovalRecord(
            id=row["id"], tool=row["tool"], target=row["target"],
            assessment_id=row["assessment_id"],
            risk_class=row["risk_class"], operation=row["operation"],
            operation_hash=row["operation_hash"], params=params,
            requesting_agent=row["requesting_agent"],
            operator_identity=row["operator_identity"],
            status=row["status"], created_at=row["created_at"],
            expires_at=row["expires_at"], decided_at=row["decided_at"],
            consumed_at=row["consumed_at"],
            decision_note=row["decision_note"])

    def _event(self, conn, approval_id, event, actor="", detail=""):
        conn.execute(
            "INSERT INTO approval_events (ts, approval_id, event, actor, "
            "detail) VALUES (?, ?, ?, ?, ?)",
            (_iso(self._now()), approval_id, event, str(actor or ""),
             str(detail or "")))

    def _mirror_audit(self, record: ApprovalRecord, event: str,
                      actor: str, ok: bool, detail: str) -> None:
        sink = self.audit_sink
        if sink is None:
            return
        try:
            if callable(sink):
                sink({"event": f"approval_{event}",
                      "approval_id": record.id, "tool": record.tool,
                      "target": record.target, "actor": actor,
                      "status": record.status, "detail": detail})
            elif callable(getattr(sink, "audit", None)):
                sink.audit(tool=record.tool, target=record.target,
                           argv_hash=record.operation_hash, ok=ok,
                           detail=f"approval {event} {record.id} "
                                  f"by {actor or '-'}: {detail}")
        except Exception:
            pass  # approval_events (same DB, same txn) is authoritative

    def _expire_row(self, conn, row, now: float):
        """Transition a stale pending/approved row to expired.
        Caller holds a transaction. Returns the fresh row."""
        if row["status"] in (ApprovalStatus.PENDING.value,
                             ApprovalStatus.APPROVED.value) \
                and row["expires_epoch"] <= now:
            conn.execute(
                "UPDATE approvals SET status='expired' WHERE id=? "
                "AND status IN ('pending','approved')", (row["id"],))
            self._event(conn, row["id"], "expired",
                        detail=f"expired at {row['expires_at']}")
            return conn.execute("SELECT * FROM approvals WHERE id=?",
                                (row["id"],)).fetchone()
        return row

    def _fetch(self, conn, approval_id, now):
        row = conn.execute("SELECT * FROM approvals WHERE id=?",
                           (str(approval_id),)).fetchone()
        if row is None:
            return None
        return self._expire_row(conn, row, now)

    # -- request / read ----------------------------------------------------

    def request_approval(self, tool, target="", params=None,
                         assessment_id="", risk_class="intrusive",
                         requesting_agent="", operation="",
                         ttl_seconds=None, dedupe=True) -> ApprovalRecord:
        """Create a pending approval for one exact operation.

        With ``dedupe`` (default), an unexpired pending/approved record
        for the identical operation hash is returned instead of piling
        up duplicates on every retry."""
        params = params if isinstance(params, dict) else {}
        target = str(target or subject_from_params(params) or "")
        assessment_id = "" if assessment_id is None else str(assessment_id)
        op_hash = operation_hash(tool, target, params, assessment_id)
        ttl = self.ttl_seconds if ttl_seconds is None else float(ttl_seconds)
        now = self._now()
        with self._lock:
            conn = self._connect()
            conn.execute("BEGIN IMMEDIATE")
            try:
                if dedupe:
                    rows = conn.execute(
                        "SELECT * FROM approvals WHERE operation_hash=? "
                        "AND status IN ('pending','approved') "
                        "ORDER BY created_at DESC", (op_hash,)).fetchall()
                    for row in rows:
                        fresh = self._expire_row(conn, row, now)
                        if fresh["status"] in ("pending", "approved"):
                            conn.execute("COMMIT")
                            return self._row_to_record(fresh)
                record = ApprovalRecord(
                    id="appr_" + uuid.uuid4().hex,
                    tool=str(tool or "").strip().lower(), target=target,
                    assessment_id=assessment_id,
                    risk_class=str(risk_class or "intrusive").lower(),
                    operation=operation or describe_operation(
                        tool, target, params, risk_class, assessment_id,
                        requesting_agent),
                    operation_hash=op_hash, params=redact_params(params),
                    requesting_agent=str(requesting_agent or ""),
                    status=ApprovalStatus.PENDING.value,
                    created_at=_iso(now), expires_at=_iso(now + ttl))
                conn.execute(
                    "INSERT INTO approvals (id, tool, target, "
                    "assessment_id, risk_class, operation, operation_hash, "
                    "params_json, requesting_agent, operator_identity, "
                    "status, created_at, expires_at, expires_epoch) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 'pending', "
                    "?, ?, ?)",
                    (record.id, record.tool, record.target,
                     record.assessment_id, record.risk_class,
                     record.operation, record.operation_hash,
                     json.dumps(record.params, sort_keys=True),
                     record.requesting_agent, record.created_at,
                     record.expires_at, now + ttl))
                self._event(conn, record.id, "requested",
                            actor=record.requesting_agent,
                            detail=record.operation)
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
        self._mirror_audit(record, "requested", record.requesting_agent,
                           False, record.operation)
        return record

    # Short alias used by entrypoints.
    request = request_approval

    def create(self, tool, target="", params=None, risk="",
               agent="", assessment_id="", ttl_seconds=None,
               requested_by=""):
        """Dashboard-enterprise interface alias for request_approval."""
        return self.request_approval(
            tool, target, params, assessment_id=assessment_id,
            risk_class=risk or "intrusive",
            requesting_agent=requested_by or agent or "dashboard",
            ttl_seconds=ttl_seconds)

    def list_pending(self, limit=100) -> list:
        return self.list(status=ApprovalStatus.PENDING.value,
                         limit=limit)

    def get(self, approval_id) -> ApprovalRecord | None:
        with self._lock:
            conn = self._connect()
            conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._fetch(conn, approval_id, self._now())
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
        return self._row_to_record(row) if row is not None else None

    def list(self, status=None, limit=100) -> list:
        with self._lock:
            conn = self._connect()
            conn.execute("BEGIN IMMEDIATE")
            try:
                now = self._now()
                for row in conn.execute(
                        "SELECT * FROM approvals WHERE status IN "
                        "('pending','approved') AND expires_epoch<=?",
                        (now,)).fetchall():
                    self._expire_row(conn, row, now)
                if status:
                    rows = conn.execute(
                        "SELECT * FROM approvals WHERE status=? "
                        "ORDER BY created_at DESC LIMIT ?",
                        (str(status).lower(), int(limit))).fetchall()
                else:
                    rows = conn.execute(
                        "SELECT * FROM approvals ORDER BY created_at DESC "
                        "LIMIT ?", (int(limit),)).fetchall()
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
        return [self._row_to_record(r) for r in rows]

    def audit_events(self, approval_id=None, limit=200) -> list:
        with self._lock:
            conn = self._connect()
            if approval_id:
                rows = conn.execute(
                    "SELECT * FROM approval_events WHERE approval_id=? "
                    "ORDER BY id LIMIT ?", (str(approval_id),
                                            int(limit))).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM approval_events ORDER BY id DESC "
                    "LIMIT ?", (int(limit),)).fetchall()
        return [{"id": r["id"], "ts": r["ts"],
                 "approval_id": r["approval_id"], "event": r["event"],
                 "actor": r["actor"], "detail": r["detail"]}
                for r in rows]

    # -- decide --------------------------------------------------------------

    def _decide(self, approval_id, operator_identity, note, verb):
        if not operator_identity or not str(operator_identity).strip():
            raise OperatorAuthError(
                "operator identity is required to decide an approval")
        operator_identity = str(operator_identity).strip()
        now = self._now()
        with self._lock:
            conn = self._connect()
            conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._fetch(conn, approval_id, now)
                if row is None:
                    raise ApprovalNotFoundError(
                        f"approval not found: {approval_id}")
                if row["status"] == ApprovalStatus.EXPIRED.value:
                    conn.execute("COMMIT")
                    raise ApprovalExpiredError(
                        f"approval {approval_id} expired at "
                        f"{row['expires_at']}; request a new one")
                allowed_from = (("pending",) if verb == "approved"
                                else ("pending", "approved"))
                if row["status"] not in allowed_from:
                    raise InvalidApprovalTransitionError(
                        f"cannot mark approval {approval_id} {verb}: "
                        f"status is {row['status']}")
                conn.execute(
                    "UPDATE approvals SET status=?, operator_identity=?, "
                    "decided_at=?, decision_note=? WHERE id=? AND status "
                    f"IN ({','.join('?' * len(allowed_from))})",
                    (verb, operator_identity, _iso(now), str(note or ""),
                     str(approval_id), *allowed_from))
                self._event(conn, str(approval_id), verb,
                            actor=operator_identity,
                            detail=str(note or ""))
                fresh = conn.execute(
                    "SELECT * FROM approvals WHERE id=?",
                    (str(approval_id),)).fetchone()
                conn.execute("COMMIT")
            except ApprovalError:
                # _fetch may have committed an expiry transition above;
                # a still-open transaction is rolled back, a closed one
                # makes ROLLBACK a no-op error we ignore.
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            except Exception:
                conn.execute("ROLLBACK")
                raise
        record = self._row_to_record(fresh)
        self._mirror_audit(record, verb, operator_identity,
                           verb == "approved", str(note or ""))
        return record

    def approve(self, approval_id, operator_identity, note=""):
        """Approve a pending record; operator identity is recorded."""
        return self._decide(approval_id, operator_identity, note,
                            ApprovalStatus.APPROVED.value)

    def reject(self, approval_id, operator_identity, note=""):
        """Reject a pending record (or revoke an approved, unconsumed
        one); operator identity is recorded."""
        return self._decide(approval_id, operator_identity, note,
                            ApprovalStatus.REJECTED.value)

    # -- validate / consume ---------------------------------------------------

    def _check_presented(self, conn, approval_id, tool, target, params,
                         assessment_id, now, audit_mismatch=True):
        """Shared validate/consume checks. Caller holds a transaction.
        Returns the row; raises ApprovalError subclasses on denial."""
        row = self._fetch(conn, approval_id, now)
        if row is None:
            raise ApprovalNotFoundError(
                f"approval not found: {approval_id}")
        status = row["status"]
        if status == ApprovalStatus.EXPIRED.value:
            raise ApprovalExpiredError(
                f"approval {approval_id} expired at {row['expires_at']}; "
                "request a new one")
        if status == ApprovalStatus.CONSUMED.value:
            raise ApprovalError(
                f"approval {approval_id} already consumed; "
                "replay/reuse rejected")
        if status == ApprovalStatus.REJECTED.value:
            raise ApprovalError(
                f"approval {approval_id} was rejected by "
                f"{row['operator_identity'] or 'operator'}")
        if status == ApprovalStatus.PENDING.value:
            raise ApprovalError(
                f"approval {approval_id} is still pending operator "
                "decision")
        expected = operation_hash(
            tool, target or subject_from_params(params), params,
            assessment_id)
        if not hmac.compare_digest(expected, row["operation_hash"]):
            if audit_mismatch:
                self._event(
                    conn, str(approval_id), "binding_mismatch",
                    detail=f"presented for tool={tool} target={target} "
                           f"assessment={assessment_id}; approved "
                           f"operation is: {row['operation']}")
            raise BindingMismatchError(
                f"approval {approval_id} is bound to a different "
                f"operation ({row['operation']}); presented tool/target/"
                "params/assessment do not match")
        return row

    def validate(self, approval_id, tool, target="", params=None,
                 assessment_id="") -> ApprovalRecord:
        """Check an approval may be consumed for this exact operation
        without consuming it (policy peeks, then consumes once every
        other gate has passed). Mismatches are audit-logged."""
        now = self._now()
        with self._lock:
            conn = self._connect()
            conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._check_presented(
                    conn, approval_id, tool, target, params or {},
                    assessment_id, now)
                conn.execute("COMMIT")
            except ApprovalError:
                try:
                    conn.execute("COMMIT")  # keep expiry/mismatch audit
                except sqlite3.Error:
                    pass
                raise
            except Exception:
                conn.execute("ROLLBACK")
                raise
        return self._row_to_record(row)

    def consume(self, approval_id, tool, target="", params=None,
                assessment_id="") -> ApprovalRecord:
        """Atomically consume an approved record for this exact
        operation. Single-use: a second consume (replay) is rejected."""
        now = self._now()
        with self._lock:
            conn = self._connect()
            conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._check_presented(
                    conn, approval_id, tool, target, params or {},
                    assessment_id, now)
                cur = conn.execute(
                    "UPDATE approvals SET status='consumed', "
                    "consumed_at=? WHERE id=? AND status='approved' "
                    "AND expires_epoch>?",
                    (_iso(now), str(approval_id), now))
                if cur.rowcount != 1:  # lost a race / just expired
                    raise ApprovalError(
                        f"approval {approval_id} could not be consumed "
                        "(already used or expired)")
                self._event(conn, str(approval_id), "consumed",
                            actor=row["requesting_agent"] or "",
                            detail=row["operation"])
                fresh = conn.execute(
                    "SELECT * FROM approvals WHERE id=?",
                    (str(approval_id),)).fetchone()
                conn.execute("COMMIT")
            except ApprovalError:
                try:
                    conn.execute("COMMIT")  # keep expiry/mismatch audit
                except sqlite3.Error:
                    pass
                raise
            except Exception:
                conn.execute("ROLLBACK")
                raise
        record = self._row_to_record(fresh)
        self._mirror_audit(record, "consumed",
                           record.operator_identity or "", True,
                           record.operation)
        return record

    # -- operators -------------------------------------------------------------

    def register_operator(self, identity, token=None) -> str:
        """Register/rotate an operator. Returns the plaintext token
        (generated when not supplied); only its salted hash is stored.
        The caller must deliver it to the operator exactly once."""
        identity = str(identity or "").strip()
        if not identity:
            raise OperatorAuthError("operator identity is required")
        token = token or generate_operator_token()
        with self._lock:
            conn = self._connect()
            conn.execute(
                "INSERT INTO operators (identity, token_hash, created_at) "
                "VALUES (?, ?, ?) ON CONFLICT(identity) DO UPDATE SET "
                "token_hash=excluded.token_hash, "
                "created_at=excluded.created_at",
                (identity, hash_operator_token(token), _iso(self._now())))
        return token

    def verify_operator(self, identity, token) -> bool:
        with self._lock:
            conn = self._connect()
            row = conn.execute(
                "SELECT token_hash FROM operators WHERE identity=?",
                (str(identity or ""),)).fetchone()
        return bool(row) and verify_operator_token(token, row["token_hash"])

    def authenticate_operator(self, token) -> str | None:
        """Return the operator identity a token belongs to, or None."""
        if not token:
            return None
        with self._lock:
            conn = self._connect()
            rows = conn.execute(
                "SELECT identity, token_hash FROM operators").fetchall()
        for row in rows:
            if verify_operator_token(token, row["token_hash"]):
                return row["identity"]
        return None

    def list_operators(self) -> list:
        with self._lock:
            conn = self._connect()
            rows = conn.execute(
                "SELECT identity, created_at FROM operators "
                "ORDER BY identity").fetchall()
        return [{"identity": r["identity"], "created_at": r["created_at"]}
                for r in rows]


def open_approval_store(db_path=None, audit_sink=None) -> ApprovalStore:
    """Store for an entrypoint. Precedence: explicit evidence DB
    (``--db``, approvals co-located there) > ``$SENTINEL_APPROVAL_DB``
    > ``~/.sentinel/approvals.db`` -- so a run and the matching
    ``sentinel approvals`` command with the same flags always agree
    on where approvals live."""
    if db_path:
        return ApprovalStore(str(db_path), audit_sink=audit_sink)
    return ApprovalStore(audit_sink=audit_sink)


_default_store = None
_default_store_lock = threading.Lock()


def default_store() -> ApprovalStore:
    """Process-wide default approval store (dashboard discovery hook).

    Path follows ``$SENTINEL_APPROVAL_DB`` / ``~/.sentinel/approvals.db``;
    entrypoints with an evidence DB construct their own co-located
    store via :func:`open_approval_store` instead."""
    global _default_store
    with _default_store_lock:
        if _default_store is None:
            _default_store = open_approval_store()
        return _default_store


get_store = default_store


def operator_identity_for_token(store, token) -> str | None:
    """Authenticate an operator token against the store registry, then
    the out-of-band env hash (``SENTINEL_OPERATOR_TOKEN_HASH`` +
    ``SENTINEL_OPERATOR_ID``, default identity ``operator``)."""
    if not token:
        return None
    if store is not None:
        identity = store.authenticate_operator(token)
        if identity:
            return identity
    env_hash = os.environ.get("SENTINEL_OPERATOR_TOKEN_HASH")
    if env_hash and verify_operator_token(token, env_hash):
        return os.environ.get("SENTINEL_OPERATOR_ID") or "operator"
    return None


def warn_if_global_approval_env(stream=None, force=False) -> bool:
    """Warn (once per process) that SENTINEL_APPROVE_INTRUSIVE no
    longer approves anything. Returns True when the var is set."""
    global _warned_global_env
    value = os.environ.get("SENTINEL_APPROVE_INTRUSIVE")
    if value is None or str(value).strip().lower() in ("", "0", "false",
                                                       "no", "off"):
        return False
    if force or not _warned_global_env:
        print("warning: SENTINEL_APPROVE_INTRUSIVE is set but no longer "
              "approves intrusive tools (per-action approvals). It is "
              "ignored; intrusive operations need an approved approval "
              "ID or interactive per-action confirmation.",
              file=stream or sys.stderr)
        _warned_global_env = True
    return True


# --------------------------------------------------------------------------
# Interactive per-action confirmation (CLI --approve-intrusive)
# --------------------------------------------------------------------------

class InteractiveApprover:
    """Interactive confirmation creating + approving the exact operation.

    Two callbacks share consent state because the agent layer and the
    registry policy gate both ask, with different params (agent:
    pre-validation; policy: validated/coerced + defaults) and different
    contracts (agent: exactly ``True``; policy: an approval ID to
    consume):

    * :meth:`agent_callback` prompts the operator for the exact
      tool/params the agent wants, remembers consent, returns True.
    * :meth:`policy_callback` reuses a matching consent (same tool,
      agent params a subset of the validated params) or prompts itself
      (direct run/workflow), then creates + approves a record bound to
      the validated operation and returns its ID for policy to consume.

    Without a TTY neither callback approves: the policy callback
    creates a pending approval and returns False, so the flag alone is
    never sufficient in scripts/CI. A "no" answer creates + rejects a
    record so the refusal is audit-logged with the operator identity.
    """

    def __init__(self, store, operator_identity, assessment_id="",
                 requesting_agent="cli", input_fn=None, output_fn=None,
                 is_tty=None):
        self.store = store
        self.operator_identity = str(operator_identity or "operator")
        self.assessment_id = assessment_id or ""
        self.requesting_agent = requesting_agent
        self._input_fn = input_fn or input
        self._output_fn = output_fn or (
            lambda text: print(text, file=sys.stderr))
        self._is_tty = is_tty
        self._consents: list = []  # (tool, raw params dict)
        self.last_approval_id: str | None = None
        self.last_approval_status: str | None = None

    def _tty(self) -> bool:
        if self._is_tty is not None:
            return bool(self._is_tty)
        try:
            return bool(sys.stdin.isatty())
        except Exception:
            return False

    def _prompt(self, tool, params) -> bool:
        target = subject_from_params(params)
        self._output_fn(
            "Intrusive operation requires per-action approval:\n"
            f"  {describe_operation(tool, target, params, 'intrusive', self.assessment_id, self.requesting_agent)}\n"
            f"  operator: {self.operator_identity}")
        try:
            answer = self._input_fn(
                "Approve this exact operation once? [y/N] ")
        except (EOFError, KeyboardInterrupt):
            self._output_fn("")
            return False
        return str(answer).strip().lower() in ("y", "yes")

    def _request(self, tool, params):
        return self.store.request_approval(
            tool, subject_from_params(params), params,
            assessment_id=self.assessment_id, risk_class="intrusive",
            requesting_agent=self.requesting_agent)

    def agent_callback(self, tool, params):
        if not self._tty():
            return False
        if not self._prompt(tool, params):
            record = self._request(tool, params)
            self.store.reject(record.id, self.operator_identity,
                              note="declined interactively (agent layer)")
            self.last_approval_id = record.id
            self.last_approval_status = ApprovalStatus.REJECTED.value
            return False
        self._consents.append((str(tool).strip().lower(),
                               dict(params or {})))
        return True

    def _take_consent(self, tool, params) -> bool:
        name = str(tool).strip().lower()
        for index, (consent_tool, raw) in enumerate(self._consents):
            if consent_tool != name:
                continue
            if all(key in params and (params[key] == value
                                      or str(params[key]) == str(value))
                   for key, value in raw.items()
                   if key not in RESERVED_PARAM_KEYS):
                del self._consents[index]  # consent is single-use
                return True
        return False

    def policy_callback(self, tool, params):
        """Return an approved approval ID (str) or False."""
        params = dict(params or {})
        if not self._take_consent(tool, params):
            if not self._tty():
                record = self._request(tool, params)
                self.last_approval_id = record.id
                self.last_approval_status = record.status
                return False
            if not self._prompt(tool, params):
                record = self._request(tool, params)
                self.store.reject(
                    record.id, self.operator_identity,
                    note="declined interactively")
                self.last_approval_id = record.id
                self.last_approval_status = ApprovalStatus.REJECTED.value
                return False
        record = self._request(tool, params)
        if record.status == ApprovalStatus.PENDING.value:
            record = self.store.approve(
                record.id, self.operator_identity,
                note="interactive per-action confirmation")
        self.last_approval_id = record.id
        self.last_approval_status = record.status
        return record.id

    __call__ = policy_callback
