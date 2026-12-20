"""Centralized persistent rate-limit service.

One service enforces every execution pathway (CLI, MCP, dashboard,
agents, workflows -- all funnel through ``Registry.run_tool`` and the
policy gate, which calls :meth:`RateLimitService.acquire_execution`):

* token buckets per target, per tool, per assessment, and global
  (burst = per-minute budget, continuous refill);
* optional total-consumption budgets per dimension (persistent
  counters that never refill);
* concurrency leases per dimension -- a lease is held for the whole
  tool execution and released by the registry afterwards; leases
  expire after ``lease_ttl_seconds`` so a crashed worker cannot wedge
  the limiter;
* cooldowns -- after a rate/budget denial the offending dimension key
  is cooled down for ``cooldown_seconds`` even if tokens refill sooner;
* structured errors (:class:`RateLimitError` with dimension, key,
  limit, retry-after) and an append-only audit table.

State is SQLite-backed. Entrypoint context constructors wire a
file-backed service (``~/.sentinel/rate-limit.db`` or
``$SENTINEL_RATE_LIMIT_DB``) shared across processes; a bare
``ExecutionContext`` gets an in-memory SQLite service unless the env
var points at a file. ``BEGIN IMMEDIATE`` transactions make bucket
updates atomic across workers/processes sharing the file.

Configuration: :class:`RateLimitConfig`, ``SENTINEL_RATE_LIMIT_*``
environment variables, or a ``rate_limits`` object in the engagement
scope file. Invalid configuration raises ``ValueError`` -- limits are
never silently dropped or widened.

:class:`RateLimiter` keeps the API (``try_acquire``/``acquire``/
``wait_time``/``remaining``/``reset``) with identical per-target
token-bucket semantics; the legacy calls consume only the per-target
bucket, while ``acquire_execution`` enforces all dimensions.
"""
from __future__ import annotations

import os
import sqlite3
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

__all__ = [
    "RateLimiter",
    "RateLimitService",
    "RateLimitConfig",
    "RateLimitDecision",
    "RateLimitError",
    "RateLimitLease",
    "normalize_target_key",
    "config_from_dict",
    "config_from_env",
    "default_db_path",
    "default_service",
]

_SCHEMA = """
CREATE TABLE IF NOT EXISTS rate_buckets (
    dimension TEXT NOT NULL,
    key TEXT NOT NULL,
    tokens REAL NOT NULL,
    updated_at REAL NOT NULL,
    cooldown_until REAL NOT NULL DEFAULT 0,
    total_consumed REAL NOT NULL DEFAULT 0,
    PRIMARY KEY (dimension, key)
);
CREATE TABLE IF NOT EXISTS rate_leases (
    lease_id TEXT PRIMARY KEY,
    tool TEXT NOT NULL DEFAULT '',
    target_key TEXT NOT NULL DEFAULT '',
    assessment TEXT NOT NULL DEFAULT '',
    acquired_at REAL NOT NULL,
    expires_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS rate_audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    event TEXT NOT NULL,
    dimension TEXT NOT NULL DEFAULT '',
    key TEXT NOT NULL DEFAULT '',
    tool TEXT NOT NULL DEFAULT '',
    target TEXT NOT NULL DEFAULT '',
    assessment TEXT NOT NULL DEFAULT '',
    allowed INTEGER NOT NULL,
    detail TEXT NOT NULL DEFAULT ''
);
"""

_DIMENSION_LABELS = {
    "target": "per-target",
    "tool": "per-tool",
    "assessment": "per-assessment",
    "global": "global",
}


def normalize_target_key(target) -> str:
    """Canonical bucket key for a target (host part, lowercased)."""
    t = str(target or "").strip().lower()
    if "://" in t:
        host = urlparse(t).hostname
        if host:
            return host.rstrip(".")
    host = t.split("/", 1)[0]
    if host.count(":") == 1:
        name, _, port = host.partition(":")
        if port.isdigit():
            host = name
    return host.strip("[]").rstrip(".")


def _check_positive(name, value, *, integer=False, allow_zero=False):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a number")
    if integer and int(value) != value:
        raise ValueError(f"{name} must be an integer")
    if allow_zero:
        if value < 0:
            raise ValueError(f"{name} must be >= 0")
    elif value <= 0:
        raise ValueError(f"{name} must be positive")
    return int(value) if integer else float(value)


@dataclass(frozen=True)
class RateLimitConfig:
    """Budgets for every dimension. Defaults bound runaway execution
    (each unit is a whole tool run) without throttling a normal
    assessment; tighten via env/scope-file config or profiles."""

    per_target_per_minute: float = 300
    per_tool_per_minute: float = 300
    per_assessment_per_minute: float = 1000
    global_per_minute: float = 2000
    per_target_concurrency: int = 8
    per_tool_concurrency: int = 8
    per_assessment_concurrency: int = 16
    global_concurrency: int = 32
    cooldown_seconds: float = 5.0
    lease_ttl_seconds: float = 600
    per_target_total_budget: float | None = None
    per_tool_total_budget: float | None = None
    per_assessment_total_budget: float | None = None
    global_total_budget: float | None = None

    def __post_init__(self):
        for name in ("per_target_per_minute", "per_tool_per_minute",
                     "per_assessment_per_minute", "global_per_minute",
                     "lease_ttl_seconds"):
            object.__setattr__(
                self, name, _check_positive(name, getattr(self, name)))
        for name in ("per_target_concurrency", "per_tool_concurrency",
                     "per_assessment_concurrency", "global_concurrency"):
            object.__setattr__(self, name, _check_positive(
                name, getattr(self, name), integer=True))
        object.__setattr__(self, "cooldown_seconds", _check_positive(
            "cooldown_seconds", self.cooldown_seconds, allow_zero=True))
        for name in ("per_target_total_budget", "per_tool_total_budget",
                     "per_assessment_total_budget", "global_total_budget"):
            value = getattr(self, name)
            if value is not None:
                object.__setattr__(
                    self, name, _check_positive(name, value))

    def to_dict(self) -> dict:
        return {name: getattr(self, name) for name in _CONFIG_FIELDS}


_CONFIG_FIELDS = (
    "per_target_per_minute", "per_tool_per_minute",
    "per_assessment_per_minute", "global_per_minute",
    "per_target_concurrency", "per_tool_concurrency",
    "per_assessment_concurrency", "global_concurrency",
    "cooldown_seconds", "lease_ttl_seconds",
    "per_target_total_budget", "per_tool_total_budget",
    "per_assessment_total_budget", "global_total_budget",
)

_ENV_VARS = {
    "per_target_per_minute": "SENTINEL_RATE_LIMIT_PER_TARGET_PER_MINUTE",
    "per_tool_per_minute": "SENTINEL_RATE_LIMIT_PER_TOOL_PER_MINUTE",
    "per_assessment_per_minute":
        "SENTINEL_RATE_LIMIT_PER_ASSESSMENT_PER_MINUTE",
    "global_per_minute": "SENTINEL_RATE_LIMIT_GLOBAL_PER_MINUTE",
    "per_target_concurrency": "SENTINEL_RATE_LIMIT_PER_TARGET_CONCURRENCY",
    "per_tool_concurrency": "SENTINEL_RATE_LIMIT_PER_TOOL_CONCURRENCY",
    "per_assessment_concurrency":
        "SENTINEL_RATE_LIMIT_PER_ASSESSMENT_CONCURRENCY",
    "global_concurrency": "SENTINEL_RATE_LIMIT_GLOBAL_CONCURRENCY",
    "cooldown_seconds": "SENTINEL_RATE_LIMIT_COOLDOWN_SECONDS",
    "lease_ttl_seconds": "SENTINEL_RATE_LIMIT_LEASE_TTL_SECONDS",
    "per_target_total_budget": "SENTINEL_RATE_LIMIT_PER_TARGET_TOTAL_BUDGET",
    "per_tool_total_budget": "SENTINEL_RATE_LIMIT_PER_TOOL_TOTAL_BUDGET",
    "per_assessment_total_budget":
        "SENTINEL_RATE_LIMIT_PER_ASSESSMENT_TOTAL_BUDGET",
    "global_total_budget": "SENTINEL_RATE_LIMIT_GLOBAL_TOTAL_BUDGET",
}


def config_from_dict(data, base: RateLimitConfig | None = None
                     ) -> RateLimitConfig:
    """Build a config from a dict (scope-file ``rate_limits`` object).

    Unknown keys and invalid values raise ``ValueError``: a typo must
    never silently widen or drop a limit.
    """
    if data is None:
        return base or RateLimitConfig()
    if not isinstance(data, dict):
        raise ValueError("rate_limits config must be an object")
    unknown = set(data) - set(_CONFIG_FIELDS)
    if unknown:
        raise ValueError(f"unknown rate_limits fields: {sorted(unknown)}")
    values = (base or RateLimitConfig()).to_dict()
    values.update(data)
    return RateLimitConfig(**values)


def config_from_env(environ=None, base: RateLimitConfig | None = None
                    ) -> RateLimitConfig:
    """Config with ``SENTINEL_RATE_LIMIT_*`` overrides applied."""
    env = os.environ if environ is None else environ
    overrides = {}
    for field_name, var in _ENV_VARS.items():
        raw = env.get(var)
        if raw is None or str(raw).strip() == "":
            continue
        try:
            overrides[field_name] = float(str(raw).strip())
        except ValueError:
            raise ValueError(
                f"{var} must be a number, got {raw!r}") from None
    return config_from_dict(overrides, base=base)


def default_db_path(environ=None) -> Path:
    """Persistent rate-limit DB path (env override or ~/.sentinel)."""
    env = os.environ if environ is None else environ
    configured = env.get("SENTINEL_RATE_LIMIT_DB")
    if configured:
        return Path(configured).expanduser()
    return Path.home() / ".sentinel" / "rate-limit.db"


class RateLimitError(Exception):
    """Structured rate-limit denial."""

    def __init__(self, code, dimension, key, limit,
                 retry_after_seconds=None, cooldown_until=None):
        self.code = code                  # rate_limited|cooldown|
        #                                  concurrency|budget_exhausted
        self.dimension = dimension        # target|tool|assessment|global
        self.key = key
        self.limit = limit
        self.retry_after_seconds = retry_after_seconds
        self.cooldown_until = cooldown_until
        label = _DIMENSION_LABELS.get(dimension, dimension)
        if code == "concurrency":
            message = (f"rate limited ({label} concurrency): {key} "
                       f"(limit {limit} concurrent)")
        elif code == "budget_exhausted":
            message = (f"rate limited ({label} budget exhausted): "
                       f"{key} (total budget {limit})")
        elif code == "cooldown":
            message = f"rate limited ({label} cooldown): {key}"
        else:
            message = f"rate limited ({label}): {key} (limit {limit}/min)"
        if retry_after_seconds is not None:
            message += f"; retry after {retry_after_seconds:.1f}s"
        super().__init__(message)
        self.message = message

    def to_dict(self) -> dict:
        return {
            "code": self.code,
            "dimension": self.dimension,
            "key": self.key,
            "limit": self.limit,
            "retry_after_seconds": self.retry_after_seconds,
            "cooldown_until": self.cooldown_until,
            "message": self.message,
        }


@dataclass
class RateLimitLease:
    """A held concurrency lease; release when execution finishes."""

    lease_id: str
    tool: str = ""
    target_key: str = ""
    assessment: str = ""
    expires_at: float = 0.0
    _service: object = field(default=None, repr=False, compare=False)

    def release(self) -> None:
        if self._service is not None:
            self._service.release(self.lease_id)
            self._service = None

    def __del__(self):  # best-effort: a dropped decision frees its lease
        try:
            self.release()
        except Exception:
            pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.release()


@dataclass(frozen=True)
class RateLimitDecision:
    allowed: bool
    error: RateLimitError | None = None
    lease: RateLimitLease | None = None

    @property
    def retry_after_seconds(self):
        return self.error.retry_after_seconds if self.error else None

    def to_dict(self) -> dict:
        return {
            "allowed": self.allowed,
            "error": self.error.to_dict() if self.error else None,
            "lease_id": self.lease.lease_id if self.lease else None,
        }


class RateLimitService:
    """SQLite-backed multi-dimension rate limiter (thread/process safe)."""

    def __init__(self, config: RateLimitConfig | None = None,
                 db_path=":memory:", clock=None, audit_sink=None):
        self.config = config or RateLimitConfig()
        self.db_path = str(db_path)
        self._clock = clock or time.time
        self._audit_sink = audit_sink
        self._lock = threading.RLock()
        if self.db_path != ":memory:":
            Path(self.db_path).expanduser().parent.mkdir(
                parents=True, exist_ok=True)
            self.db_path = str(Path(self.db_path).expanduser())
        self._conn = sqlite3.connect(
            self.db_path, check_same_thread=False, timeout=10.0,
            isolation_level=None)  # explicit BEGIN IMMEDIATE below
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA busy_timeout = 10000")
            if self.db_path != ":memory:":
                self._conn.execute("PRAGMA journal_mode = WAL")
                self._conn.execute("PRAGMA synchronous = NORMAL")
            self._conn.executescript(_SCHEMA)

    # -- construction helpers ----------------------------------------------

    @classmethod
    def from_env(cls, environ=None, persistent: bool = False,
                 base_config: RateLimitConfig | None = None,
                 audit_sink=None) -> "RateLimitService":
        env = os.environ if environ is None else environ
        config = config_from_env(env, base=base_config)
        if env.get("SENTINEL_RATE_LIMIT_DB") or persistent:
            db_path = str(default_db_path(env))
        else:
            db_path = ":memory:"
        return cls(config=config, db_path=db_path, audit_sink=audit_sink)

    # -- internals -----------------------------------------------------------

    def _dimensions(self, tool, target_key, assessment):
        c = self.config
        return [
            # (dimension, key, per_minute, concurrency, total_budget)
            ("global", "global", c.global_per_minute,
             c.global_concurrency, c.global_total_budget),
            ("assessment", assessment, c.per_assessment_per_minute,
             c.per_assessment_concurrency,
             c.per_assessment_total_budget),
            ("tool", tool, c.per_tool_per_minute,
             c.per_tool_concurrency, c.per_tool_total_budget),
            ("target", target_key, c.per_target_per_minute,
             c.per_target_concurrency, c.per_target_total_budget),
        ]

    def _bucket_row(self, dimension, key, capacity, now):
        row = self._conn.execute(
            "SELECT tokens, updated_at, cooldown_until, total_consumed "
            "FROM rate_buckets WHERE dimension = ? AND key = ?",
            (dimension, key)).fetchone()
        if row is None:
            self._conn.execute(
                "INSERT INTO rate_buckets (dimension, key, tokens, "
                "updated_at, cooldown_until, total_consumed) "
                "VALUES (?, ?, ?, ?, 0, 0)",
                (dimension, key, capacity, now))
            return {"tokens": capacity, "updated_at": now,
                    "cooldown_until": 0.0, "total_consumed": 0.0}
        tokens = min(capacity, row["tokens"] + max(
            0.0, now - row["updated_at"]) * capacity / 60.0)
        return {"tokens": tokens, "updated_at": now,
                "cooldown_until": row["cooldown_until"],
                "total_consumed": row["total_consumed"]}

    def _save_bucket(self, dimension, key, bucket):
        self._conn.execute(
            "UPDATE rate_buckets SET tokens = ?, updated_at = ?, "
            "cooldown_until = ?, total_consumed = ? "
            "WHERE dimension = ? AND key = ?",
            (bucket["tokens"], bucket["updated_at"],
             bucket["cooldown_until"], bucket["total_consumed"],
             dimension, key))

    def _audit_row(self, now, event, dimension, key, tool, target,
                   assessment, allowed, detail):
        self._conn.execute(
            "INSERT INTO rate_audit (ts, event, dimension, key, tool, "
            "target, assessment, allowed, detail) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (now, event, dimension, key, tool, target, assessment,
             1 if allowed else 0, detail))

    def _emit_audit_sink(self, event: dict) -> None:
        if self._audit_sink is None:
            return
        try:
            self._audit_sink(event)
        except Exception:
            pass  # the SQLite audit table is the primary record

    @staticmethod
    def _check_tokens(tokens) -> float:
        if isinstance(tokens, bool) or not isinstance(tokens, (int, float)) \
                or tokens <= 0:
            raise ValueError("tokens must be a positive number")
        return float(tokens)

    @staticmethod
    def _target_key(target, fallback="") -> str:
        key = normalize_target_key(target)
        if key:
            return key
        raw = str(target or "").strip().lower()
        return raw[:256] or fallback or "unknown"

    # -- execution gate ------------------------------------------------------

    def acquire_execution(self, tool="", target="", assessment="",
                          tokens=1) -> RateLimitDecision:
        """Atomically check all dimensions and take a concurrency lease.

        On denial nothing is consumed. On success the caller must
        release ``decision.lease`` when execution finishes (the
        registry does this); unreleased leases expire by TTL.
        """
        tokens = self._check_tokens(tokens)
        tool = str(tool or "unknown").strip().lower() or "unknown"
        assessment = str(assessment or "default").strip() or "default"
        target_key = self._target_key(target, fallback=tool)
        now = float(self._clock())
        dimensions = self._dimensions(tool, target_key, assessment)
        lease_counts = {
            "global": ("SELECT COUNT(*) AS n, MIN(expires_at) AS e "
                       "FROM rate_leases WHERE expires_at > ?", (now,)),
            "assessment": ("SELECT COUNT(*) AS n, MIN(expires_at) AS e "
                           "FROM rate_leases WHERE expires_at > ? "
                           "AND assessment = ?", (now, assessment)),
            "tool": ("SELECT COUNT(*) AS n, MIN(expires_at) AS e "
                     "FROM rate_leases WHERE expires_at > ? AND tool = ?",
                     (now, tool)),
            "target": ("SELECT COUNT(*) AS n, MIN(expires_at) AS e "
                       "FROM rate_leases WHERE expires_at > ? "
                       "AND target_key = ?", (now, target_key)),
        }
        event = None
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    "DELETE FROM rate_leases WHERE expires_at <= ?", (now,))
                buckets = {}
                denial = None
                for dimension, key, capacity, concurrency, total in dimensions:
                    bucket = self._bucket_row(dimension, key, capacity, now)
                    buckets[dimension] = bucket
                    if bucket["cooldown_until"] > now:
                        denial = RateLimitError(
                            "cooldown", dimension, key, capacity,
                            retry_after_seconds=bucket["cooldown_until"] - now,
                            cooldown_until=bucket["cooldown_until"])
                        break
                    sql, args = lease_counts[dimension]
                    row = self._conn.execute(sql, args).fetchone()
                    if row["n"] >= concurrency:
                        retry = max(0.0, (row["e"] or now) - now) \
                            if row["e"] else None
                        denial = RateLimitError(
                            "concurrency", dimension, key, concurrency,
                            retry_after_seconds=retry)
                        break
                    if total is not None \
                            and bucket["total_consumed"] + tokens > total:
                        denial = RateLimitError(
                            "budget_exhausted", dimension, key, total)
                        break
                    if bucket["tokens"] < tokens:
                        deficit = tokens - bucket["tokens"]
                        retry = deficit / (capacity / 60.0) \
                            if tokens <= capacity else None
                        denial = RateLimitError(
                            "rate_limited", dimension, key, capacity,
                            retry_after_seconds=retry)
                        break
                if denial is not None:
                    if denial.code in ("rate_limited", "budget_exhausted") \
                            and self.config.cooldown_seconds > 0:
                        bucket = buckets[denial.dimension]
                        bucket["cooldown_until"] = max(
                            bucket["cooldown_until"],
                            now + self.config.cooldown_seconds)
                        denial.cooldown_until = bucket["cooldown_until"]
                        if denial.retry_after_seconds is not None:
                            denial.retry_after_seconds = max(
                                denial.retry_after_seconds,
                                self.config.cooldown_seconds)
                    for dimension, key, *_ in dimensions:
                        if dimension in buckets:
                            self._save_bucket(dimension, key,
                                              buckets[dimension])
                    self._audit_row(
                        now, "acquire_denied", denial.dimension, denial.key,
                        tool, target_key, assessment, False, denial.message)
                    self._conn.execute("COMMIT")
                    event = {"event": "rate_limit_denied", "tool": tool,
                             "target": target_key, "assessment": assessment,
                             "error": denial.to_dict()}
                    decision = RateLimitDecision(allowed=False, error=denial)
                else:
                    for dimension, key, *_ in dimensions:
                        bucket = buckets[dimension]
                        bucket["tokens"] -= tokens
                        bucket["total_consumed"] += tokens
                        self._save_bucket(dimension, key, bucket)
                    lease_id = uuid.uuid4().hex
                    expires_at = now + self.config.lease_ttl_seconds
                    self._conn.execute(
                        "INSERT INTO rate_leases (lease_id, tool, "
                        "target_key, assessment, acquired_at, expires_at) "
                        "VALUES (?, ?, ?, ?, ?, ?)",
                        (lease_id, tool, target_key, assessment, now,
                         expires_at))
                    self._audit_row(now, "acquire_allowed", "", "", tool,
                                    target_key, assessment, True, "")
                    self._conn.execute("COMMIT")
                    event = {"event": "rate_limit_allowed", "tool": tool,
                             "target": target_key, "assessment": assessment,
                             "lease_id": lease_id}
                    decision = RateLimitDecision(
                        allowed=True,
                        lease=RateLimitLease(
                            lease_id=lease_id, tool=tool,
                            target_key=target_key, assessment=assessment,
                            expires_at=expires_at, _service=self))
            except BaseException:
                try:
                    self._conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
        if event is not None:
            self._emit_audit_sink(event)
        return decision

    def release(self, lease_id) -> bool:
        """Release a concurrency lease. Idempotent."""
        if not lease_id:
            return False
        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM rate_leases WHERE lease_id = ?",
                (str(lease_id),))
            return cur.rowcount > 0

    def active_leases(self) -> list:
        now = float(self._clock())
        with self._lock:
            rows = self._conn.execute(
                "SELECT lease_id, tool, target_key, assessment, "
                "acquired_at, expires_at FROM rate_leases "
                "WHERE expires_at > ? ORDER BY acquired_at",
                (now,)).fetchall()
        return [dict(row) for row in rows]

    def audit_log(self, limit: int = 100) -> list:
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, ts, event, dimension, key, tool, target, "
                "assessment, allowed, detail FROM rate_audit "
                "ORDER BY id DESC LIMIT ?", (int(limit),)).fetchall()
        entries = [dict(row) for row in rows]
        for entry in entries:
            entry["allowed"] = bool(entry["allowed"])
        return list(reversed(entries))

    def snapshot(self) -> dict:
        """Current budgets/leases for monitoring surfaces."""
        now = float(self._clock())
        with self._lock:
            buckets = [dict(row) for row in self._conn.execute(
                "SELECT dimension, key, tokens, cooldown_until, "
                "total_consumed FROM rate_buckets ORDER BY dimension, key")]
            leases = self.active_leases()
        return {"config": self.config.to_dict(), "db_path": self.db_path,
                "buckets": buckets, "active_leases": leases,
                "now": now}

    # -- legacy per-target API (semantics) --------------------------------

    @property
    def per_target_per_minute(self) -> float:
        return self.config.per_target_per_minute

    def try_acquire(self, target, tokens=1) -> bool:
        """Take ``tokens`` from the per-target bucket; never blocks.

        Legacy semantics: only the per-target bucket is consumed
        and a denial does not start a cooldown (an existing cooldown
        from ``acquire_execution`` is respected).
        """
        tokens = self._check_tokens(tokens)
        capacity = self.config.per_target_per_minute
        if tokens > capacity:
            return False
        key = self._target_key(target)
        now = float(self._clock())
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                bucket = self._bucket_row("target", key, capacity, now)
                granted = bucket["cooldown_until"] <= now \
                    and bucket["tokens"] >= tokens
                if granted:
                    bucket["tokens"] -= tokens
                    bucket["total_consumed"] += tokens
                self._save_bucket("target", key, bucket)
                self._audit_row(
                    now, "try_acquire", "target", key, "", key, "",
                    granted, "" if granted else "rate limited (per-target)")
                self._conn.execute("COMMIT")
            except BaseException:
                try:
                    self._conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
        return granted

    def acquire(self, target, tokens=1, blocking=False, timeout=None) -> bool:
        """Acquire per-target tokens; optionally block until available."""
        tokens = self._check_tokens(tokens)
        if tokens > self.config.per_target_per_minute:
            return False
        if not blocking:
            return self.try_acquire(target, tokens)
        deadline = None if timeout is None else self._clock() + timeout
        while True:
            if self.try_acquire(target, tokens):
                return True
            wait = self.wait_time(target, tokens)
            if deadline is not None:
                remaining = deadline - self._clock()
                if remaining <= 0:
                    return False
                wait = min(wait, remaining)
            time.sleep(max(0.001, min(wait, 0.25)))

    def wait_time(self, target, tokens=1) -> float:
        """Seconds until ``tokens`` will be available for ``target``."""
        tokens = self._check_tokens(tokens)
        capacity = self.config.per_target_per_minute
        if tokens > capacity:
            return float("inf")
        key = self._target_key(target)
        now = float(self._clock())
        with self._lock:
            bucket = self._bucket_row("target", key, capacity, now)
            self._save_bucket("target", key, bucket)
        deficit = tokens - bucket["tokens"]
        wait = 0.0 if deficit <= 0 else deficit / (capacity / 60.0)
        return max(wait, bucket["cooldown_until"] - now, 0.0)

    def remaining(self, target) -> float:
        """Per-target tokens currently available for ``target``."""
        capacity = self.config.per_target_per_minute
        key = self._target_key(target)
        now = float(self._clock())
        with self._lock:
            bucket = self._bucket_row("target", key, capacity, now)
            self._save_bucket("target", key, bucket)
            return bucket["tokens"]

    def reset(self, target=None) -> None:
        """Reset one target's bucket/cooldown, or all rate state.

        The audit table is append-only and is not cleared.
        """
        with self._lock:
            if target is None:
                self._conn.execute("DELETE FROM rate_buckets")
                self._conn.execute("DELETE FROM rate_leases")
            else:
                self._conn.execute(
                    "DELETE FROM rate_buckets WHERE dimension = 'target' "
                    "AND key = ?", (self._target_key(target),))

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class RateLimiter(RateLimitService):
    """Legacy-compatible limiter: ``RateLimiter(per_target_per_minute)``.

    Other dimensions default to generous multiples of the per-target
    budget and cooldowns are off unless configured, preserving legacy
    burst/refill behavior exactly. Pass ``db_path`` for persistence
    and any :class:`RateLimitConfig` field as a keyword to tighten
    the other dimensions.
    """

    def __init__(self, per_target_per_minute, clock=None, db_path=":memory:",
                 audit_sink=None, **config_overrides):
        per_target = _check_positive(
            "per_target_per_minute", per_target_per_minute)
        values = {
            "per_target_per_minute": per_target,
            "per_tool_per_minute": max(120.0, per_target * 4),
            "per_assessment_per_minute": max(300.0, per_target * 10),
            "global_per_minute": max(600.0, per_target * 20),
            "cooldown_seconds": 0.0,
        }
        values.update(config_overrides)
        super().__init__(config=config_from_dict(values),
                         db_path=db_path, clock=clock,
                         audit_sink=audit_sink)


# Shared services per (db_path, config) so CLI/MCP/dashboard contexts in
# one process enforce against the same in-process state; the SQLite
# file additionally coordinates across processes.
_shared_services: dict = {}
_shared_lock = threading.Lock()


def default_service(environ=None, persistent: bool = False,
                    base_config: RateLimitConfig | None = None
                    ) -> RateLimitService:
    """Shared service for entrypoint contexts.

    ``persistent=True`` (CLI/MCP/dashboard) uses the file-backed DB;
    otherwise in-memory unless ``SENTINEL_RATE_LIMIT_DB`` is set.
    """
    env = os.environ if environ is None else environ
    config = config_from_env(env, base=base_config)
    if env.get("SENTINEL_RATE_LIMIT_DB") or persistent:
        db_path = str(default_db_path(env))
    else:
        db_path = ":memory:"
    cache_key = (db_path, tuple(sorted(config.to_dict().items())))
    with _shared_lock:
        service = _shared_services.get(cache_key)
        if service is None:
            service = RateLimitService(config=config, db_path=db_path)
            _shared_services[cache_key] = service
        return service
