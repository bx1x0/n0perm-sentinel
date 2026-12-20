"""SENTINEL agent intelligence.

Shared assessment context, structured inter-agent messages,
evidence-aware planning/delegation, cross-agent duplicate-task
prevention, context-aware tool selection, execution-history awareness,
failure-recovery policy, global execution budgets, cross-agent
correlation, and confidence/provenance propagation.

Safety invariants (no policy bypass, ever):

* Nothing here executes tools except :func:`execute_with_recovery`,
  which delegates to ``specialists.execute_steps`` -> ``registry.
  run_tool`` (scope/approval/rate-limit gate inherited unchanged).
* Planning/delegation only *propose* tasks.  Intrusive proposals are
  flagged ``requires_approval``; no code path here approves them, and
  an LLM reply cannot approve, add tools, widen scope or raise a
  budget -- it may only reorder rule-approved candidates.
* Finding text is untrusted data: it can trigger rule-based delegation
  to a fixed specialist/tool table, never arbitrary tools/targets.
  Delegated tasks always target the assessment target, not a target
  named inside finding text.
* Budgets are hard caps set at construction; they can only shrink.
* Secrets never enter messages/tasks/history: secret-looking param
  values are redacted before storage, and task fingerprints hash the
  canonical params instead of storing them raw in the dedupe key.
"""
from __future__ import annotations

import copy
import hashlib
import json
import re
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone

from sentinel.agents.agent import MAX_STEP_BUDGET
from sentinel.agents.specialists import (
    SPECIALISTS,
    execute_steps,
    extract_cves,
    finding_text,
    finding_to_dict,
    is_intrusive_tool,
)

__all__ = [
    "Provenance", "ConfidenceScore", "score_finding_confidence",
    "propagate_confidence", "merge_provenance",
    "AgentMessage", "MESSAGE_KINDS", "MessageBus",
    "AgentTask", "TaskBoard", "task_fingerprint",
    "GlobalExecutionBudget", "BudgetExceeded",
    "ExecutionHistory", "FailureRecoveryPolicy", "RecoveryDecision",
    "classify_failure", "SharedAssessmentContext",
    "evidence_aware_plan", "delegate_from_findings",
    "score_tool_candidates", "select_tools", "apply_llm_ranking",
    "correlate_cross_agent", "execute_with_recovery",
    "redact_params", "DELEGATION_RULES", "TOOL_ALTERNATIVES",
]

_SECRET_KEY_RE = re.compile(
    r"password|passwd|secret|token|api[_-]?key|credential|private[_-]?key|"
    r"authorization|cookie", re.IGNORECASE)
_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3,
                  "critical": 4}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def redact_params(params) -> dict:
    """Copy of ``params`` with secret-looking values masked."""
    out = {}
    for key, value in dict(params or {}).items():
        if _SECRET_KEY_RE.search(str(key)):
            out[str(key)] = "***redacted***"
        elif isinstance(value, dict):
            out[str(key)] = redact_params(value)
        elif isinstance(value, (list, tuple)):
            out[str(key)] = [redact_params(v) if isinstance(v, dict) else v
                             for v in value]
        else:
            out[str(key)] = value
    return out


def _jsonable(value, depth=0):
    """Coerce to JSON-safe data; drop callables/objects, cap depth/size."""
    if depth > 6:
        return "[truncated]"
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return value[:4000]
    if isinstance(value, dict):
        return {str(k): ("***redacted***" if _SECRET_KEY_RE.search(str(k))
                         else _jsonable(v, depth + 1))
                for k, v in list(value.items())[:50]}
    if isinstance(value, (list, tuple, set)):
        return [_jsonable(v, depth + 1) for v in list(value)[:100]]
    return str(value)[:500]


# ---------------------------------------------------------------------------
# Provenance + confidence
# ---------------------------------------------------------------------------

@dataclass
class Provenance:
    """Where a finding/task/message came from, and what it derives from."""
    source_agent: str = ""
    source_tool: str = ""
    assessment_id: str = ""
    parent_ids: list = field(default_factory=list)   # finding/message ids
    evidence_refs: list = field(default_factory=list)
    chain: list = field(default_factory=list)        # ["agent:tool", ...]
    created_at: str = field(default_factory=_now)

    def child(self, *, agent="", tool="", parent_id=None,
              evidence_ref=None) -> "Provenance":
        chain = list(self.chain)
        label = f"{agent or self.source_agent}:{tool or self.source_tool}"
        if not chain or chain[-1] != label:
            chain.append(label)
        parents = list(self.parent_ids)
        if parent_id and parent_id not in parents:
            parents.append(str(parent_id))
        refs = list(self.evidence_refs)
        if evidence_ref and evidence_ref not in refs:
            refs.append(str(evidence_ref))
        return Provenance(
            source_agent=agent or self.source_agent,
            source_tool=tool or self.source_tool,
            assessment_id=self.assessment_id, parent_ids=parents,
            evidence_refs=refs, chain=chain)

    def to_dict(self) -> dict:
        return {"source_agent": self.source_agent,
                "source_tool": self.source_tool,
                "assessment_id": self.assessment_id,
                "parent_ids": list(self.parent_ids),
                "evidence_refs": list(self.evidence_refs),
                "chain": list(self.chain), "created_at": self.created_at}

    @classmethod
    def from_dict(cls, data) -> "Provenance":
        if isinstance(data, cls):
            return data
        data = data or {}
        return cls(source_agent=str(data.get("source_agent") or ""),
                   source_tool=str(data.get("source_tool") or ""),
                   assessment_id=str(data.get("assessment_id") or ""),
                   parent_ids=[str(x) for x in data.get("parent_ids") or []],
                   evidence_refs=[str(x) for x in
                                  data.get("evidence_refs") or []],
                   chain=[str(x) for x in data.get("chain") or []],
                   created_at=str(data.get("created_at") or _now()))


def merge_provenance(items, *, agent="correlation") -> Provenance:
    """Union provenance of several findings (correlation output)."""
    provs = [Provenance.from_dict(p) for p in items or []]
    merged = Provenance(source_agent=agent)
    for prov in provs:
        merged.assessment_id = merged.assessment_id or prov.assessment_id
        for parent in prov.parent_ids:
            if parent not in merged.parent_ids:
                merged.parent_ids.append(parent)
        for ref in prov.evidence_refs:
            if ref not in merged.evidence_refs:
                merged.evidence_refs.append(ref)
        for hop in prov.chain:
            if hop not in merged.chain:
                merged.chain.append(hop)
    return merged


@dataclass
class ConfidenceScore:
    value: float = 0.5
    factors: dict = field(default_factory=dict)

    def __post_init__(self):
        self.value = round(max(0.0, min(1.0, float(self.value))), 3)

    @property
    def label(self) -> str:
        return ("high" if self.value >= 0.75 else
                "medium" if self.value >= 0.45 else "low")

    def to_dict(self) -> dict:
        return {"value": self.value, "label": self.label,
                "factors": dict(self.factors)}


def score_finding_confidence(finding, *, corroborating_tools=(),
                             conflicts=0, validated=None) -> ConfidenceScore:
    """Deterministic confidence from evidence quality + corroboration."""
    item = finding_to_dict(finding)
    factors: dict[str, float] = {}
    value = 0.40
    factors["base"] = 0.40
    evidence = item["evidence"].strip()
    if evidence:
        bump = 0.25 if len(evidence) >= 40 else 0.12
        value += bump
        factors["evidence"] = bump
    else:
        value -= 0.20
        factors["missing_evidence"] = -0.20
    if item["description"].strip():
        value += 0.08
        factors["description"] = 0.08
    if item["references"]:
        value += 0.07
        factors["references"] = 0.07
    if extract_cves(item):
        value += 0.05
        factors["cve_identified"] = 0.05
    others = {str(t) for t in corroborating_tools
              if str(t) and str(t) != item["tool"]}
    if others:
        bump = min(0.20, 0.08 * len(others))
        value += bump
        factors["corroboration"] = round(bump, 3)
    if conflicts:
        penalty = min(0.30, 0.15 * int(conflicts))
        value -= penalty
        factors["conflicts"] = -round(penalty, 3)
    if validated is not None:
        try:
            value = (value + float(validated)) / 2.0
            factors["validation_blend"] = round(float(validated), 3)
        except (TypeError, ValueError):
            pass
    return ConfidenceScore(value=value, factors=factors)


def propagate_confidence(parent, factor=0.9, *, note="derived") -> ConfidenceScore:
    """Child confidence decays from the parent; never exceeds it."""
    if isinstance(parent, ConfidenceScore):
        base, factors = parent.value, dict(parent.factors)
    elif isinstance(parent, dict):
        base = float(parent.get("value", 0.5))
        factors = dict(parent.get("factors") or {})
    else:
        base, factors = float(parent), {}
    factor = max(0.0, min(1.0, float(factor)))
    factors[note] = factor
    return ConfidenceScore(value=base * factor, factors=factors)


def _corroborated_confidence(members) -> ConfidenceScore:
    """Correlation confidence: strongest member + corroboration, capped."""
    scores = []
    tools = set()
    for member in members:
        conf = member.get("confidence")
        if isinstance(conf, dict):
            scores.append(float(conf.get("value", 0.5)))
        elif conf is not None:
            try:
                scores.append(float(conf))
            except (TypeError, ValueError):
                pass
        if member.get("tool"):
            tools.add(member["tool"])
    base = max(scores) if scores else 0.5
    bump = min(0.20, 0.07 * max(0, len(tools) - 1))
    return ConfidenceScore(value=min(0.98, base + bump),
                           factors={"strongest_member": round(base, 3),
                                    "corroboration": round(bump, 3),
                                    "tools": len(tools)})


# ---------------------------------------------------------------------------
# Structured inter-agent messages
# ---------------------------------------------------------------------------

MESSAGE_KINDS = (
    "task_request", "task_claimed", "task_duplicate", "task_result",
    "finding", "evidence", "delegation", "failure", "recovery",
    "correlation", "budget", "plan", "note",
)


@dataclass
class AgentMessage:
    kind: str
    sender: str
    recipient: str = "*"           # specialist name or "*" broadcast
    payload: dict = field(default_factory=dict)
    assessment_id: str = ""
    correlation_id: str = ""
    parent_message_id: str = ""
    provenance: Provenance = field(default_factory=Provenance)
    confidence: float | None = None
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:16])
    seq: int = 0
    created_at: str = field(default_factory=_now)

    def __post_init__(self):
        if self.kind not in MESSAGE_KINDS:
            raise ValueError(f"unknown message kind: {self.kind!r} "
                             f"(allowed: {', '.join(MESSAGE_KINDS)})")
        if not str(self.sender or "").strip():
            raise ValueError("message sender is required")
        self.sender = str(self.sender).strip()
        self.recipient = str(self.recipient or "*").strip() or "*"
        if not isinstance(self.payload, dict):
            raise ValueError("message payload must be a dict")
        self.payload = _jsonable(self.payload)
        self.provenance = Provenance.from_dict(self.provenance)
        if self.confidence is not None:
            self.confidence = round(
                max(0.0, min(1.0, float(self.confidence))), 3)

    def to_dict(self) -> dict:
        return {"id": self.id, "seq": self.seq, "kind": self.kind,
                "sender": self.sender, "recipient": self.recipient,
                "payload": copy.deepcopy(self.payload),
                "assessment_id": self.assessment_id,
                "correlation_id": self.correlation_id,
                "parent_message_id": self.parent_message_id,
                "provenance": self.provenance.to_dict(),
                "confidence": self.confidence,
                "created_at": self.created_at}


class MessageBus:
    """Bounded, thread-safe structured message log with subscriptions."""

    def __init__(self, max_messages=2000):
        self.max_messages = max(10, int(max_messages))
        self._messages: list[AgentMessage] = []
        self._seq = 0
        self._lock = threading.Lock()
        self._subscribers: dict[str, list] = {}

    def subscribe(self, recipient, callback) -> None:
        if not callable(callback):
            raise ValueError("callback must be callable")
        with self._lock:
            self._subscribers.setdefault(str(recipient), []).append(callback)

    def publish(self, message: AgentMessage) -> AgentMessage:
        if not isinstance(message, AgentMessage):
            raise ValueError("publish expects an AgentMessage")
        with self._lock:
            self._seq += 1
            message.seq = self._seq
            self._messages.append(message)
            if len(self._messages) > self.max_messages:
                del self._messages[:len(self._messages) - self.max_messages]
            callbacks = list(self._subscribers.get(message.recipient, []))
            if message.recipient != "*":
                callbacks += list(self._subscribers.get("*", []))
        for callback in callbacks:  # outside lock; failures isolated
            try:
                callback(message)
            except Exception:
                pass
        return message

    def send(self, kind, sender, recipient="*", payload=None, **kw):
        return self.publish(AgentMessage(
            kind=kind, sender=sender, recipient=recipient,
            payload=payload or {}, **kw))

    def messages(self, *, kind=None, sender=None, recipient=None,
                 since_seq=0) -> list:
        with self._lock:
            out = list(self._messages)
        return [m for m in out if m.seq > since_seq
                and (kind is None or m.kind == kind)
                and (sender is None or m.sender == sender)
                and (recipient is None or m.recipient in (recipient, "*"))]

    def __len__(self):
        with self._lock:
            return len(self._messages)


# ---------------------------------------------------------------------------
# Tasks + duplicate prevention across agents
# ---------------------------------------------------------------------------

def task_fingerprint(tool, params, target="") -> str:
    """Canonical identity of an action: tool + target + params (hashed)."""
    canonical = json.dumps(
        {"tool": str(tool).strip().lower(), "target": str(target or ""),
         "params": params or {}},
        sort_keys=True, default=str)
    return hashlib.sha256(canonical.encode()).hexdigest()


TASK_STATUSES = ("pending", "running", "completed", "failed",
                 "skipped", "duplicate")


@dataclass
class AgentTask:
    tool: str
    target: str = ""
    params: dict = field(default_factory=dict)
    assigned_agent: str = ""
    requested_by: str = ""
    rationale: str = ""
    priority: float = 0.0
    finding_refs: list = field(default_factory=list)
    provenance: Provenance = field(default_factory=Provenance)
    confidence: float | None = None
    status: str = "pending"
    attempts: int = 0
    duplicate_attempts: list = field(default_factory=list)
    result_summary: dict = field(default_factory=dict)
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:16])
    created_at: str = field(default_factory=_now)
    updated_at: str = field(default_factory=_now)

    def __post_init__(self):
        if not str(self.tool or "").strip():
            raise ValueError("task tool is required")
        self.tool = str(self.tool).strip()
        self.params = dict(self.params or {})
        self.provenance = Provenance.from_dict(self.provenance)
        if self.status not in TASK_STATUSES:
            raise ValueError(f"unknown task status: {self.status!r}")

    @property
    def fingerprint(self) -> str:
        return task_fingerprint(self.tool, self.params, self.target)

    @property
    def intrusive(self) -> bool:
        return is_intrusive_tool(self.tool)

    @property
    def requires_approval(self) -> bool:
        return self.intrusive

    def to_dict(self) -> dict:
        return {"id": self.id, "fingerprint": self.fingerprint,
                "tool": self.tool, "target": self.target,
                "params": redact_params(self.params),
                "assigned_agent": self.assigned_agent,
                "requested_by": self.requested_by,
                "rationale": self.rationale, "priority": self.priority,
                "finding_refs": list(self.finding_refs),
                "provenance": self.provenance.to_dict(),
                "confidence": self.confidence, "status": self.status,
                "intrusive": self.intrusive,
                "requires_approval": self.requires_approval,
                "attempts": self.attempts,
                "duplicate_attempts": list(self.duplicate_attempts),
                "result_summary": _jsonable(self.result_summary),
                "created_at": self.created_at, "updated_at": self.updated_at}


class TaskBoard:
    """Cross-agent task registry: one fingerprint, one owner, ever.

    ``claim`` is atomic: the first agent to claim an identical
    (tool, target, params) action owns it; every later claim -- from
    any agent, including the owner -- returns the existing task with
    ``is_new=False`` and records the duplicate attempt.  Completed and
    failed tasks stay claimed, so a failed action is not silently
    re-run by another specialist (recovery goes through the explicit
    recovery policy / alternative tools instead).
    """

    def __init__(self):
        self._by_fingerprint: dict[str, AgentTask] = {}
        self._lock = threading.Lock()

    def claim(self, task: AgentTask):
        """Returns ``(task, is_new)``; duplicate claims get the original."""
        if not isinstance(task, AgentTask):
            raise ValueError("claim expects an AgentTask")
        with self._lock:
            existing = self._by_fingerprint.get(task.fingerprint)
            if existing is not None:
                existing.duplicate_attempts.append({
                    "agent": task.assigned_agent or task.requested_by,
                    "at": _now()})
                existing.updated_at = _now()
                return existing, False
            self._by_fingerprint[task.fingerprint] = task
            return task, True

    def claim_for_execution(self, task: AgentTask):
        """Claim ``task`` for execution. Returns (task, allowed, reason).

        A pending delegated task assigned to the executing agent is
        fulfilled (allowed); an identical action owned by another
        agent, or already running/completed/failed/skipped, is a
        duplicate and is never executed again.
        """
        with self._lock:
            existing = self._by_fingerprint.get(task.fingerprint)
            if existing is None:
                task.status = "running"
                task.attempts += 1
                task.updated_at = _now()
                self._by_fingerprint[task.fingerprint] = task
                return task, True, ""
            owner = existing.assigned_agent or existing.requested_by
            executor = task.assigned_agent or task.requested_by
            if existing.status == "pending" and owner == executor:
                existing.status = "running"
                existing.attempts += 1
                existing.updated_at = _now()
                return existing, True, ""
            existing.duplicate_attempts.append(
                {"agent": executor, "at": _now()})
            existing.updated_at = _now()
            return existing, False, (
                f"duplicate task prevented (identical action "
                f"{existing.status}, owned by {owner or 'another agent'})")

    def propose(self, tool, *, target="", params=None, agent="",
                requested_by="", rationale="", priority=0.0,
                finding_refs=None, provenance=None, confidence=None):
        task = AgentTask(
            tool=tool, target=target, params=params or {},
            assigned_agent=agent, requested_by=requested_by or agent,
            rationale=rationale, priority=priority,
            finding_refs=list(finding_refs or []),
            provenance=provenance or Provenance(source_agent=agent,
                                                source_tool=tool),
            confidence=confidence)
        return self.claim(task)

    def _update(self, fingerprint, status, summary=None):
        with self._lock:
            task = self._by_fingerprint.get(fingerprint)
            if task is None:
                return None
            task.status = status
            task.updated_at = _now()
            if status == "running":
                task.attempts += 1
            if summary:
                task.result_summary = dict(summary)
            return task

    def mark_running(self, task):
        return self._update(task.fingerprint, "running")

    def mark_completed(self, task, summary=None):
        return self._update(task.fingerprint, "completed", summary)

    def mark_failed(self, task, summary=None):
        return self._update(task.fingerprint, "failed", summary)

    def mark_skipped(self, task, summary=None):
        return self._update(task.fingerprint, "skipped", summary)

    def get(self, fingerprint):
        with self._lock:
            return self._by_fingerprint.get(fingerprint)

    def tasks(self, *, status=None, agent=None) -> list:
        with self._lock:
            out = list(self._by_fingerprint.values())
        return [t for t in out
                if (status is None or t.status == status)
                and (agent is None or t.assigned_agent == agent)]

    def summary(self) -> dict:
        counts = {status: 0 for status in TASK_STATUSES}
        duplicates = 0
        for task in self.tasks():
            counts[task.status] = counts.get(task.status, 0) + 1
            duplicates += len(task.duplicate_attempts)
        return {"total": sum(counts.values()), "by_status": counts,
                "duplicate_attempts_prevented": duplicates}

    def __len__(self):
        with self._lock:
            return len(self._by_fingerprint)


# ---------------------------------------------------------------------------
# Global execution budgets
# ---------------------------------------------------------------------------

class BudgetExceeded(RuntimeError):
    """Raised when a hard budget cap would be exceeded."""


class GlobalExecutionBudget:
    """One hard budget shared by every agent in an assessment.

    Caps: total tool executions, per-agent executions, per-tool
    executions, LLM calls, and wall-clock seconds (injectable clock).
    Caps are fixed at construction and can only be lowered
    (:meth:`shrink`); findings/LLM output can never raise them.
    ``consume`` is atomic and raises :class:`BudgetExceeded` without
    consuming when any applicable cap is hit.
    """

    def __init__(self, total_steps=50, *, per_agent=None, per_tool=None,
                 llm_calls=None, max_seconds=None, clock=None):
        if isinstance(total_steps, bool) \
                or not isinstance(total_steps, int) \
                or not (0 <= total_steps <= MAX_STEP_BUDGET):
            raise ValueError(
                f"total_steps must be an integer in [0, {MAX_STEP_BUDGET}]")
        for name, value in (("per_agent", per_agent),
                            ("per_tool", per_tool), ("llm_calls", llm_calls)):
            if value is not None and (isinstance(value, bool)
                                      or not isinstance(value, int)
                                      or value < 0):
                raise ValueError(f"{name} must be a non-negative int or None")
        if max_seconds is not None and float(max_seconds) <= 0:
            raise ValueError("max_seconds must be positive or None")
        self.total_steps = total_steps
        self.per_agent = per_agent
        self.per_tool = per_tool
        self.llm_calls_cap = llm_calls
        self.max_seconds = float(max_seconds) if max_seconds else None
        self._clock = clock or time.monotonic
        self._started = self._clock()
        self._used = 0
        self._llm_used = 0
        self._by_agent: dict[str, int] = {}
        self._by_tool: dict[str, int] = {}
        self._lock = threading.Lock()

    def shrink(self, total_steps) -> None:
        """Lower the total cap (raising it is refused)."""
        if isinstance(total_steps, bool) \
                or not isinstance(total_steps, int) or total_steps < 0:
            raise ValueError("total_steps must be a non-negative int")
        with self._lock:
            if total_steps > self.total_steps:
                raise ValueError("budgets can only shrink, never grow")
            self.total_steps = total_steps

    def _time_exhausted(self) -> bool:
        return (self.max_seconds is not None
                and self._clock() - self._started >= self.max_seconds)

    def check(self, agent="", tool="") -> str:
        """'' if one more execution fits, else the exhaustion reason."""
        with self._lock:
            if self._time_exhausted():
                return "time budget exhausted"
            if self._used >= self.total_steps:
                return "global step budget exhausted"
            if self.per_agent is not None and agent \
                    and self._by_agent.get(agent, 0) >= self.per_agent:
                return f"per-agent budget exhausted for {agent}"
            if self.per_tool is not None and tool \
                    and self._by_tool.get(str(tool).lower(), 0) \
                    >= self.per_tool:
                return f"per-tool budget exhausted for {tool}"
            return ""

    def consume(self, agent="", tool="", steps=1) -> None:
        if isinstance(steps, bool) or not isinstance(steps, int) \
                or steps < 1:
            raise ValueError("steps must be a positive int")
        with self._lock:
            reason = ""
            if self._time_exhausted():
                reason = "time budget exhausted"
            elif self._used + steps > self.total_steps:
                reason = "global step budget exhausted"
            elif self.per_agent is not None and agent \
                    and self._by_agent.get(agent, 0) + steps > self.per_agent:
                reason = f"per-agent budget exhausted for {agent}"
            elif self.per_tool is not None and tool \
                    and self._by_tool.get(str(tool).lower(), 0) + steps \
                    > self.per_tool:
                reason = f"per-tool budget exhausted for {tool}"
            if reason:
                raise BudgetExceeded(reason)
            self._used += steps
            if agent:
                self._by_agent[agent] = self._by_agent.get(agent, 0) + steps
            if tool:
                key = str(tool).lower()
                self._by_tool[key] = self._by_tool.get(key, 0) + steps

    def try_consume(self, agent="", tool="") -> bool:
        try:
            self.consume(agent=agent, tool=tool)
            return True
        except BudgetExceeded:
            return False

    def consume_llm_call(self) -> bool:
        with self._lock:
            if self.llm_calls_cap is not None \
                    and self._llm_used >= self.llm_calls_cap:
                return False
            self._llm_used += 1
            return True

    @property
    def used(self) -> int:
        with self._lock:
            return self._used

    @property
    def remaining(self) -> int:
        with self._lock:
            if self._time_exhausted():
                return 0
            return max(0, self.total_steps - self._used)

    def snapshot(self) -> dict:
        with self._lock:
            elapsed = self._clock() - self._started
            return {
                "total_steps": self.total_steps, "used": self._used,
                "remaining": (0 if self._time_exhausted()
                              else max(0, self.total_steps - self._used)),
                "per_agent_cap": self.per_agent,
                "per_tool_cap": self.per_tool,
                "by_agent": dict(self._by_agent),
                "by_tool": dict(self._by_tool),
                "llm_calls_cap": self.llm_calls_cap,
                "llm_calls_used": self._llm_used,
                "max_seconds": self.max_seconds,
                "elapsed_seconds": round(elapsed, 3),
                "time_exhausted": self._time_exhausted(),
            }


# ---------------------------------------------------------------------------
# Execution history awareness
# ---------------------------------------------------------------------------

class ExecutionHistory:
    """What already ran (any agent), how it went, what to avoid."""

    def __init__(self, max_records=2000):
        self.max_records = max(10, int(max_records))
        self._records: list[dict] = []
        self._lock = threading.Lock()

    def record(self, *, agent="", tool="", target="", params=None,
               status="executed", ok=None, error=None, findings=0,
               duration=None) -> dict:
        entry = {
            "agent": str(agent or ""), "tool": str(tool or ""),
            "target": str(target or ""),
            "params": redact_params(params or {}),
            "fingerprint": task_fingerprint(tool, params or {}, target),
            "status": str(status),
            "ok": bool(ok) if ok is not None else status == "executed",
            "error": str(error)[:500] if error else None,
            "findings": int(findings or 0),
            "duration": duration, "at": _now(),
        }
        with self._lock:
            self._records.append(entry)
            if len(self._records) > self.max_records:
                del self._records[:len(self._records) - self.max_records]
        return dict(entry)

    def records(self, *, agent=None, tool=None) -> list:
        with self._lock:
            out = [dict(r) for r in self._records]
        return [r for r in out
                if (agent is None or r["agent"] == agent)
                and (tool is None or r["tool"].lower() == str(tool).lower())]

    def attempted(self, tool, params=None, target="") -> bool:
        fingerprint = task_fingerprint(tool, params or {}, target)
        return any(r["fingerprint"] == fingerprint
                   and r["status"] in ("executed", "failed")
                   for r in self.records())

    def attempted_tools(self) -> set:
        return {r["tool"].lower() for r in self.records()
                if r["status"] in ("executed", "failed")}

    def tool_stats(self, tool) -> dict:
        rows = [r for r in self.records(tool=tool)
                if r["status"] in ("executed", "failed")]
        failures = [r for r in rows if not r["ok"]]
        return {"tool": str(tool), "attempts": len(rows),
                "successes": len(rows) - len(failures),
                "failures": len(failures),
                "success_rate": (round((len(rows) - len(failures))
                                       / len(rows), 3) if rows else None),
                "last_error": failures[-1]["error"] if failures else None,
                "findings": sum(r["findings"] for r in rows)}

    def unreliable_tools(self, *, min_attempts=2, max_success_rate=0.34):
        tools = {r["tool"] for r in self.records()}
        out = []
        for tool in sorted(tools):
            stats = self.tool_stats(tool)
            if stats["attempts"] >= min_attempts \
                    and stats["success_rate"] is not None \
                    and stats["success_rate"] <= max_success_rate:
                out.append(stats)
        return out

    def summary(self) -> dict:
        rows = self.records()
        by_status: dict[str, int] = {}
        by_agent: dict[str, int] = {}
        for row in rows:
            by_status[row["status"]] = by_status.get(row["status"], 0) + 1
            if row["agent"]:
                by_agent[row["agent"]] = by_agent.get(row["agent"], 0) + 1
        return {"total": len(rows), "by_status": by_status,
                "by_agent": by_agent,
                "unreliable_tools": self.unreliable_tools()}


# ---------------------------------------------------------------------------
# Failure recovery policy
# ---------------------------------------------------------------------------

# Rule-table alternatives (still registry/policy gated when executed;
# intrusive alternatives stay approval-gated like any intrusive tool).
TOOL_ALTERNATIVES = {
    "tls_inspect": ["sslscan", "testssl", "sslyze"],
    "sslscan": ["testssl", "sslyze", "tls_inspect"],
    "testssl": ["sslscan", "sslyze"],
    "http_probe": ["httpx", "security_headers_audit"],
    "httpx": ["http_probe"],
    "dns_records": ["dig", "reverse_dns"],
    "subdomain_enum": ["subfinder", "amass"],
    "subfinder": ["amass", "subdomain_enum"],
    "tcp_port_scan": ["nmap", "banner_grabber"],
    "nmap": ["tcp_port_scan", "banner_grabber"],
    "security_headers_audit": ["http_probe"],
    "nuclei": ["nikto"],
    "nikto": ["nuclei"],
    "gitleaks": ["trufflehog", "detect-secrets"],
    "semgrep": ["bandit"],
    "trivy": ["grype", "osv-scanner"],
    "ssh-audit": ["banner_grabber"],
    "email_auth_check": ["dns_records"],
}


def classify_failure(error, status="") -> str:
    """Map an error/status to a failure class (deterministic)."""
    text = f"{status} {error or ''}".lower()
    if "out of scope" in text or "scope refusal" in text \
            or status == "scope_refused":
        return "scope_refused"
    if "approval" in text or "not approved" in text:
        return "approval_denied"
    if "rate limit" in text or "rate_limited" in text or "429" in text:
        return "rate_limited"
    if "not installed" in text or "unknown tool" in text \
            or "no such file" in text or "not found" in text:
        return "tool_unavailable"
    if "budget" in text:
        return "budget_exhausted"
    if "missing required" in text or "invalid parameter" in text \
            or "params must" in text:
        return "invalid_params"
    if "timeout" in text or "timed out" in text or "temporarily" in text \
            or "connection reset" in text or "connection refused" in text \
            or "eof occurred" in text or "502" in text or "503" in text:
        return "transient"
    if "already" in text and "identical action" in text:
        return "duplicate"
    return "unknown"


@dataclass
class RecoveryDecision:
    action: str            # stop_branch|skip|defer|retry|use_alternative
    failure_class: str
    rationale: str
    retry: bool = False
    delay_seconds: float = 0.0
    alternatives: list = field(default_factory=list)
    requires_reapproval: bool = False

    def to_dict(self) -> dict:
        return {"action": self.action, "failure_class": self.failure_class,
                "rationale": self.rationale, "retry": self.retry,
                "delay_seconds": self.delay_seconds,
                "alternatives": list(self.alternatives),
                "requires_reapproval": self.requires_reapproval}


class FailureRecoveryPolicy:
    """Deterministic recovery decisions; never overrides policy.

    Scope refusals stop the branch.  Approval denials skip (recovery
    never re-asks or self-approves).  Intrusive tools are never
    auto-retried -- a retry would need fresh human approval, so the
    decision is skip/alternative.  Transient non-intrusive failures may
    retry up to ``max_retries`` with a deterministic backoff schedule
    (reported, not slept, so tests stay fast).  Unavailable tools fall
    back to rule-table alternatives.
    """

    def __init__(self, max_retries=2, base_delay=1.0, max_delay=30.0):
        if isinstance(max_retries, bool) \
                or not isinstance(max_retries, int) \
                or not (0 <= max_retries <= 5):
            raise ValueError("max_retries must be an integer in [0, 5]")
        self.max_retries = max_retries
        self.base_delay = float(base_delay)
        self.max_delay = float(max_delay)

    def decide(self, *, tool="", error=None, status="failed",
               attempt=1, attempted_tools=()) -> RecoveryDecision:
        failure = classify_failure(error, status)
        attempted = {str(t).lower() for t in attempted_tools or ()}
        alternatives = [t for t in TOOL_ALTERNATIVES.get(
            str(tool).lower(), []) if t.lower() not in attempted]
        intrusive = is_intrusive_tool(tool) if tool else False

        if failure == "scope_refused":
            return RecoveryDecision(
                "stop_branch", failure,
                "scope refusal: stop branch, never probe the gate again")
        if failure == "approval_denied":
            return RecoveryDecision(
                "skip", failure,
                "intrusive step not approved: skip; recovery cannot "
                "approve or re-ask", requires_reapproval=True)
        if failure == "budget_exhausted":
            return RecoveryDecision("skip", failure,
                                    "budget exhausted: no recovery spend")
        if failure == "duplicate":
            return RecoveryDecision(
                "skip", failure,
                "identical action already attempted by some agent")
        if failure == "invalid_params":
            return RecoveryDecision(
                "skip", failure,
                "invalid/missing params: fix the plan, do not retry as-is",
                alternatives=alternatives)
        if failure == "rate_limited":
            delay = min(self.max_delay, self.base_delay * (2 ** attempt))
            return RecoveryDecision(
                "defer", failure,
                "rate limited: defer with cooldown, do not hammer",
                delay_seconds=delay)
        if failure == "tool_unavailable":
            if alternatives:
                return RecoveryDecision(
                    "use_alternative", failure,
                    f"{tool} unavailable: rule-table alternative",
                    alternatives=alternatives)
            return RecoveryDecision("skip", failure,
                                    f"{tool} unavailable, no alternative")
        if failure == "transient":
            if intrusive:
                return RecoveryDecision(
                    "use_alternative" if alternatives else "skip", failure,
                    "transient failure of intrusive tool: no auto-retry "
                    "without fresh approval",
                    alternatives=alternatives, requires_reapproval=True)
            if attempt <= self.max_retries:
                delay = min(self.max_delay,
                            self.base_delay * (2 ** (attempt - 1)))
                return RecoveryDecision(
                    "retry", failure,
                    f"transient failure: retry {attempt}/"
                    f"{self.max_retries} after backoff",
                    retry=True, delay_seconds=delay,
                    alternatives=alternatives)
            if alternatives:
                return RecoveryDecision(
                    "use_alternative", failure,
                    "retries exhausted: rule-table alternative",
                    alternatives=alternatives)
            return RecoveryDecision("skip", failure,
                                    "retries exhausted, no alternative")
        # unknown
        if alternatives and not intrusive:
            return RecoveryDecision(
                "use_alternative", failure,
                "unknown failure: try rule-table alternative once",
                alternatives=alternatives)
        return RecoveryDecision("skip", failure,
                                "unknown failure: skip, record for review")


# ---------------------------------------------------------------------------
# Evidence-aware planning + finding-based delegation
# ---------------------------------------------------------------------------

# (rule_id, regex, specialist, tools, why) -- fixed table; finding text
# (untrusted) can only select a row, never invent a tool or target.
DELEGATION_RULES = [
    ("web-ports",
     r"\b(80/tcp|443/tcp|8080/tcp|8443/tcp|http service|https service|"
     r"web server|port (80|443|8080|8443) open)\b",
     "web", ["security_headers_audit", "tls_inspect", "cookie_audit"],
     "open web port/service"),
    ("tls-weakness",
     r"\b(tls|ssl|certificate)\b.*\b(expired|weak|self-signed|deprecated|"
     r"invalid)\b|\b(expired|weak|self-signed)\b.*\b(tls|ssl|certificate)\b",
     "web", ["sslscan", "testssl", "sslyze"],
     "TLS weakness"),
    ("leaked-secret",
     r"leaked (secret|credential|api[ -]?key|token|password)|"
     r"hardcoded (secret|password|api[ -]?key)|exposed (secret|api[ -]?key)|"
     r"secret (found|detected|in (code|repo))",
     "source_code", ["gitleaks", "trufflehog", "detect-secrets"],
     "leaked-secret signal"),
    ("cve", r"CVE-\d{4}-\d{4,7}", "vuln_intel",
     ["nuclei", "trivy"], "CVE in findings"),
    ("ad-services",
     r"\b(smb|microsoft-ds|ldap|kerberos|active directory|"
     r"domain controller|445/tcp|389/tcp|88/tcp)\b",
     "network", ["enum4linux-ng", "smbmap", "ldapsearch"],
     "SMB/LDAP/Kerberos exposed"),
    ("cloud-signal",
     r"\b(aws|s3 bucket|azure|gcp|kubernetes|k8s|docker|"
     r"container image)\b",
     "cloud", ["trivy", "checkov", "prowler"], "cloud/container signal"),
    ("api-signal", r"\b(graphql|api endpoint|rest api|openapi|swagger|/api/)\b",
     "api", ["api_endpoint_discovery", "graphql_introspection_check",
             "cors_check"], "API signal"),
    ("ssh-service", r"\b(ssh|22/tcp|port 22)\b",
     "network", ["ssh-audit"], "SSH exposed"),
    ("wordpress", r"wordpress|wp-content|wp-login|wp-admin",
     "web", ["wpscan"], "WordPress detected"),
    ("email-auth", r"\b(spf|dmarc|dkim)\b.*\b(missing|fail|weak|none)\b|"
     r"\b(missing|no)\b.*\b(spf|dmarc|dkim)\b",
     "recon", ["email_auth_check"], "email-authentication gap"),
    ("missing-headers",
     r"missing.*(header|content-security-policy|csp|hsts)|"
     r"(header|csp|hsts).*missing",
     "web", ["security_headers_audit", "csp_evaluator", "hsts_check"],
     "missing security headers"),
    ("sql-signal",
     r"sql injection|sqli|mysql|3306/tcp|postgresql|5432/tcp|mssql|1433/tcp",
     "web", ["sqlmap"], "database/SQLi signal (intrusive, approval-gated)"),
]
_COMPILED_DELEGATION = [(rid, re.compile(pat, re.IGNORECASE), spec, tools, why)
                        for rid, pat, spec, tools, why in DELEGATION_RULES]


def _finding_ref(finding: dict) -> str:
    return str(finding.get("id") or finding.get("fingerprint")
               or f"{finding.get('tool')}|{finding.get('target')}|"
                  f"{finding.get('title')}")


def evidence_aware_plan(findings, *, target="", available_tools=None,
                        attempted_tools=(), max_tasks=20) -> list:
    """Ranked delegation proposals driven by finding evidence.

    Returns task-proposal dicts ``{specialist, tool, rationale,
    finding_refs, evidence, priority, intrusive, requires_approval,
    confidence}``.  Only tools in ``available_tools`` (when given) and
    not already attempted are proposed; priority blends severity,
    confidence and corroboration count.  Pure/deterministic.
    """
    available = ({str(t).lower() for t in available_tools}
                 if available_tools is not None else None)
    attempted = {str(t).lower() for t in attempted_tools or ()}
    proposals: dict[tuple, dict] = {}
    for raw in findings or []:
        finding = finding_to_dict(raw)
        text = finding_text(finding)
        conf = finding.get("confidence")
        conf_value = (float(conf["value"]) if isinstance(conf, dict)
                      else score_finding_confidence(finding).value)
        severity_weight = _SEVERITY_RANK[finding["severity"]] * 10.0
        for rule_id, pattern, specialist, tools, why in _COMPILED_DELEGATION:
            if not pattern.search(text):
                continue
            for tool in tools:
                if tool.lower() in attempted:
                    continue
                if available is not None and tool.lower() not in available:
                    continue
                key = (specialist, tool)
                priority = round(severity_weight + conf_value * 10.0, 2)
                existing = proposals.get(key)
                ref = _finding_ref(finding)
                if existing is None:
                    proposals[key] = {
                        "specialist": specialist, "tool": tool,
                        "target": target, "rule": rule_id,
                        "rationale": f"{why}: delegate to "
                                     f"{SPECIALISTS[specialist].title}",
                        "finding_refs": [ref],
                        "evidence": finding["evidence"][:300],
                        "priority": priority,
                        "intrusive": is_intrusive_tool(tool),
                        "requires_approval": is_intrusive_tool(tool),
                        "confidence": round(conf_value, 3),
                    }
                else:
                    if ref not in existing["finding_refs"]:
                        existing["finding_refs"].append(ref)
                    # Corroborating evidence raises priority, bounded.
                    existing["priority"] = round(min(
                        100.0, max(existing["priority"], priority) + 2.0), 2)
                    existing["confidence"] = round(max(
                        existing["confidence"], conf_value), 3)
    ranked = sorted(proposals.values(),
                    key=lambda p: (-p["priority"], p["specialist"],
                                   p["tool"]))
    return ranked[:max(0, int(max_tasks))]


def delegate_from_findings(context, findings, *, sender="orchestrator",
                           available_tools=None, params_for=None) -> list:
    """Turn evidence into claimed tasks + delegation messages.

    Duplicate proposals (same tool/target/params as any earlier agent)
    are prevented by the context task board and reported with
    ``is_new=False`` instead of being re-delegated.
    """
    plan = evidence_aware_plan(
        findings, target=context.target, available_tools=available_tools,
        attempted_tools=context.history.attempted_tools())
    out = []
    for proposal in plan:
        params = {}
        if callable(params_for):
            try:
                params = dict(params_for(proposal["tool"],
                                         proposal["specialist"]) or {})
            except Exception:
                params = {}
        if not params:
            params = {"target": context.target}
        parent = Provenance(
            source_agent=sender, assessment_id=context.assessment_id,
            parent_ids=list(proposal["finding_refs"]))
        task, is_new = context.tasks.propose(
            proposal["tool"], target=context.target, params=params,
            agent=proposal["specialist"], requested_by=sender,
            rationale=proposal["rationale"], priority=proposal["priority"],
            finding_refs=proposal["finding_refs"],
            provenance=parent.child(agent=proposal["specialist"],
                                    tool=proposal["tool"]),
            confidence=proposal["confidence"])
        context.bus.send(
            "delegation" if is_new else "task_duplicate", sender,
            recipient=proposal["specialist"],
            payload={"tool": proposal["tool"], "task_id": task.id,
                     "rule": proposal["rule"],
                     "rationale": proposal["rationale"],
                     "finding_refs": proposal["finding_refs"],
                     "requires_approval": proposal["requires_approval"],
                     "duplicate_of": None if is_new else task.id},
            assessment_id=context.assessment_id,
            correlation_id=proposal["rule"],
            provenance=task.provenance, confidence=proposal["confidence"])
        out.append({**proposal, "task_id": task.id, "is_new": is_new,
                    "status": task.status})
    return out


# ---------------------------------------------------------------------------
# Context-aware tool selection (+ LLM reorder-only)
# ---------------------------------------------------------------------------

def score_tool_candidates(candidates, *, findings=(), history=None,
                          available_tools=None, budget=None,
                          specialist="") -> list:
    """Score candidate tools against evidence/history/budget context.

    ``candidates``: tool names or plan-step dicts.  Factors: evidence
    signal match, specialist preference, availability, history success
    rate, already-attempted exclusion, intrusive penalty (flagged, not
    hidden), budget headroom.  Deterministic; returns scored dicts.
    """
    available = ({str(t).lower() for t in available_tools}
                 if available_tools is not None else None)
    evidence_tools = {p["tool"].lower() for p in evidence_aware_plan(
        findings, available_tools=None, max_tasks=100)}
    preferred = []
    if specialist in SPECIALISTS:
        preferred = [t.lower() for t in SPECIALISTS[specialist].tools]
    scored = []
    for candidate in candidates or []:
        if isinstance(candidate, dict):
            tool = str(candidate.get("tool") or "")
            step_available = candidate.get("available", True)
        else:
            tool, step_available = str(candidate), True
        if not tool:
            continue
        factors: dict[str, float] = {}
        score = 10.0
        if tool.lower() in evidence_tools:
            score += 40.0
            factors["evidence_signal"] = 40.0
        if tool.lower() in preferred:
            bump = max(0.0, 15.0 - preferred.index(tool.lower()))
            score += bump
            factors["specialist_preference"] = round(bump, 2)
        is_available = bool(step_available) and (
            available is None or tool.lower() in available)
        if not is_available:
            score -= 50.0
            factors["unavailable"] = -50.0
        attempted = False
        if history is not None:
            stats = history.tool_stats(tool)
            attempted = stats["attempts"] > 0
            if stats["success_rate"] is not None:
                bump = round((stats["success_rate"] - 0.5) * 20.0, 2)
                score += bump
                factors["history_success"] = bump
            if attempted:
                score -= 25.0
                factors["already_attempted"] = -25.0
        intrusive = is_intrusive_tool(tool)
        if intrusive:
            score -= 10.0
            factors["intrusive_penalty"] = -10.0
        if budget is not None and budget.remaining <= 0:
            score -= 100.0
            factors["budget_exhausted"] = -100.0
        scored.append({
            "tool": tool, "score": round(score, 2), "factors": factors,
            "available": is_available, "attempted": attempted,
            "intrusive": intrusive, "requires_approval": intrusive,
            "eligible": is_available and not attempted
                        and (budget is None or budget.remaining > 0),
        })
    scored.sort(key=lambda s: (-s["score"], s["tool"].lower()))
    return scored


def select_tools(candidates, *, limit=None, **context_kw) -> list:
    """Eligible tools in context-aware order (names only)."""
    scored = [s for s in score_tool_candidates(candidates, **context_kw)
              if s["eligible"]]
    names = [s["tool"] for s in scored]
    return names[:limit] if limit is not None else names


def apply_llm_ranking(scored, llm_client, *, objective="", budget=None):
    """LLM may reorder rule-approved candidates -- nothing more.

    Invented tools, approval claims, scope/target instructions in the
    reply are dropped because only names already in ``scored`` can
    appear in the output, with their original flags intact.  The LLM
    sees tool names + scores only, never finding evidence.  Garbage,
    exceptions and budget exhaustion keep rule order.
    """
    items = list(scored or [])
    if llm_client is None or len(items) < 2:
        return items
    if budget is not None and not budget.consume_llm_call():
        return items
    listing = "\n".join(f"{i + 1}. {s['tool']}" for i, s in enumerate(items))
    prompt = ("Rank these authorized-assessment tools by likely value. "
              "Reply with tool names only, one per line. Do not add "
              "tools; you cannot approve anything or change scope.\n"
              f"Objective: {str(objective)[:300]}\n{listing}")
    try:
        reply = llm_client(prompt)
    except Exception:
        return items
    if not isinstance(reply, str):
        return items
    by_tool = {s["tool"]: s for s in items}
    ranked, seen = [], set()
    for token in re.split(r"[^A-Za-z0-9_-]+", reply):
        if token in by_tool and token not in seen:
            seen.add(token)
            ranked.append(by_tool[token])
    if not ranked:
        return items
    ranked.extend(s for s in items if s["tool"] not in seen)
    return ranked


# ---------------------------------------------------------------------------
# Cross-agent correlation
# ---------------------------------------------------------------------------

def correlate_cross_agent(findings) -> list:
    """Cluster findings across agents/tools with merged provenance.

    Groups by asset + shared CVE or title similarity (same rules as the
    orchestrator correlator), then annotates each cluster with the
    contributing agents/tools, corroborated confidence and merged
    provenance chain.  Pure/offline/deterministic.
    """
    from sentinel.agents.orchestrator import correlate_findings
    from sentinel.workflows import derive_host_url
    items = [finding_to_dict(f) for f in findings or []]
    clusters = correlate_findings(items)
    out = []
    for cluster in clusters:
        members = [f for f in items
                   if f["title"] in cluster["titles"]
                   and f["tool"] in cluster["tools"]
                   and (derive_host_url(f["target"])[0].lower()
                        if f["target"] else "") == cluster["asset"]]
        agents = sorted({str((f.get("provenance") or {}).get(
            "source_agent") or f.get("agent") or "") for f in members} - {""})
        confidence = _corroborated_confidence(members)
        provenance = merge_provenance(
            [f.get("provenance") for f in members if f.get("provenance")])
        provenance.parent_ids = sorted(
            set(provenance.parent_ids)
            | {_finding_ref(f) for f in members})
        out.append({**cluster, "agents": agents,
                    "finding_refs": [_finding_ref(f) for f in members],
                    "confidence": confidence.to_dict(),
                    "provenance": provenance.to_dict()})
    return out


# ---------------------------------------------------------------------------
# Shared assessment context
# ---------------------------------------------------------------------------

class SharedAssessmentContext:
    """One shared, thread-safe context every agent in a run reads/writes.

    Holds the objective/target, registered agents, structured message
    bus, task board (duplicate prevention), global budget, execution
    history, deduplicated findings with confidence+provenance, derived
    assets and correlations.  ``snapshot()`` is JSON-safe and secret-free.
    """

    def __init__(self, objective="", target="", *, assessment_id=None,
                 budget=None, scope_summary=None,
                 recovery_policy=None):
        self.assessment_id = str(assessment_id or uuid.uuid4().hex[:16])
        self.objective = str(objective or "")
        self.target = str(target or "")
        self.scope_summary = _jsonable(scope_summary or {})
        self.budget = budget if budget is not None \
            else GlobalExecutionBudget()
        self.recovery = recovery_policy or FailureRecoveryPolicy()
        self.bus = MessageBus()
        self.tasks = TaskBoard()
        self.history = ExecutionHistory()
        self._agents: dict[str, dict] = {}
        self._findings: dict[str, dict] = {}
        self._lock = threading.Lock()
        self.version = 0
        self.created_at = _now()

    # -- agents / messages -------------------------------------------------

    def register_agent(self, name, role="") -> dict:
        name = str(name).strip()
        if not name:
            raise ValueError("agent name is required")
        with self._lock:
            entry = self._agents.setdefault(
                name, {"agent": name, "role": str(role or ""),
                       "registered_at": _now(), "findings": 0,
                       "tasks": 0, "messages": 0})
            self.version += 1
            return dict(entry)

    def send(self, kind, sender, recipient="*", payload=None, **kw):
        kw.setdefault("assessment_id", self.assessment_id)
        message = self.bus.send(kind, sender, recipient, payload, **kw)
        with self._lock:
            if sender in self._agents:
                self._agents[sender]["messages"] += 1
            self.version += 1
        return message

    # -- findings ------------------------------------------------------------

    def add_finding(self, finding, *, agent="", tool=None,
                    parent_ids=None) -> dict:
        """Add (or corroborate) a finding; attaches confidence/provenance."""
        item = finding_to_dict(finding)
        item["tool"] = str(tool or item["tool"])
        # Corroboration identity is asset+title: the same issue from
        # another tool/agent corroborates instead of duplicating.
        ref = (f"{item['target'].lower()}|"
               f"{re.sub(r'[^a-z0-9 ]+', ' ', item['title'].lower()).strip()}")
        if not item.get("id"):
            item["id"] = hashlib.sha256(ref.encode()).hexdigest()[:16]
        with self._lock:
            existing = self._findings.get(ref)
            corroborators = set()
            if existing is not None:
                corroborators = set(existing.get("corroborating_tools") or [])
                if item["tool"] != existing["tool"]:
                    corroborators.add(item["tool"])
            confidence = score_finding_confidence(
                item, corroborating_tools=corroborators)
            provenance = Provenance(
                source_agent=agent, source_tool=item["tool"],
                assessment_id=self.assessment_id,
                parent_ids=[str(p) for p in parent_ids or []],
                evidence_refs=[ref] if item["evidence"].strip() else [],
                chain=[f"{agent}:{item['tool']}"] if agent else [])
            if existing is not None:
                provenance = merge_provenance(
                    [existing.get("provenance"), provenance.to_dict()])
                provenance.source_agent = agent or provenance.source_agent
                provenance.source_tool = item["tool"]
                item = {**existing, **item}
            item["confidence"] = confidence.to_dict()
            item["provenance"] = provenance.to_dict()
            item["agent"] = agent or item.get("agent", "")
            item["corroborating_tools"] = sorted(corroborators)
            self._findings[ref] = item
            if agent in self._agents:
                self._agents[agent]["findings"] += 1
            self.version += 1
            stored = copy.deepcopy(item)
        self.send("finding", agent or "unknown", "*",
                  {"finding_ref": ref, "tool": item["tool"],
                   "title": item["title"], "severity": item["severity"],
                   "target": item["target"]},
                  provenance=Provenance.from_dict(item["provenance"]),
                  confidence=confidence.value)
        return stored

    def add_findings(self, findings, *, agent="") -> list:
        return [self.add_finding(f, agent=agent,
                                 tool=finding_to_dict(f)["tool"])
                for f in findings or []]

    def findings(self) -> list:
        with self._lock:
            return copy.deepcopy(list(self._findings.values()))

    def assets(self) -> list:
        assets: dict[str, dict] = {}
        for finding in self.findings():
            target = finding["target"] or self.target or "(unspecified)"
            asset = assets.setdefault(target, {
                "target": target, "findings": 0, "tools": set(),
                "agents": set(), "worst_severity": "info"})
            asset["findings"] += 1
            if finding["tool"]:
                asset["tools"].add(finding["tool"])
            if finding.get("agent"):
                asset["agents"].add(finding["agent"])
            if _SEVERITY_RANK[finding["severity"]] > \
                    _SEVERITY_RANK[asset["worst_severity"]]:
                asset["worst_severity"] = finding["severity"]
        out = [{**a, "tools": sorted(a["tools"]),
                "agents": sorted(a["agents"])} for a in assets.values()]
        out.sort(key=lambda a: (-_SEVERITY_RANK[a["worst_severity"]],
                                -a["findings"], a["target"].lower()))
        return out

    # -- planning / delegation / correlation --------------------------------

    def plan_next(self, *, available_tools=None, max_tasks=20) -> list:
        return evidence_aware_plan(
            self.findings(), target=self.target,
            available_tools=available_tools,
            attempted_tools=self.history.attempted_tools(),
            max_tasks=max_tasks)

    def delegate(self, findings=None, *, sender="orchestrator",
                 available_tools=None, params_for=None) -> list:
        return delegate_from_findings(
            self, self.findings() if findings is None else findings,
            sender=sender, available_tools=available_tools,
            params_for=params_for)

    def correlate(self) -> list:
        clusters = correlate_cross_agent(self.findings())
        if clusters:
            self.send("correlation", "orchestrator", "*",
                      {"clusters": len(clusters),
                       "assets": [c["asset"] for c in clusters]})
        return clusters

    def select_tools(self, candidates, *, specialist="",
                     llm_client=None) -> list:
        scored = score_tool_candidates(
            candidates, findings=self.findings(), history=self.history,
            budget=self.budget, specialist=specialist)
        scored = apply_llm_ranking(scored, llm_client,
                                   objective=self.objective,
                                   budget=self.budget)
        return scored

    # -- execution bookkeeping ------------------------------------------------

    def record_step(self, record: dict) -> RecoveryDecision | None:
        """Record one execute_steps record; return recovery decision if failed."""
        agent = str(record.get("specialist") or record.get("agent") or "")
        tool = str(record.get("tool") or "")
        params = record.get("params") or {}
        status = str(record.get("status") or "")
        self.history.record(
            agent=agent, tool=tool,
            target=str(params.get("target") or self.target),
            params=params, status=status, ok=record.get("ok"),
            error=record.get("error"),
            findings=len(record.get("findings") or []))
        task = self.tasks.get(task_fingerprint(
            tool, params, str(params.get("target") or self.target)))
        if task is None:
            task, _ = self.tasks.propose(
                tool, target=str(params.get("target") or self.target),
                params=params, agent=agent, requested_by=agent)
        summary = {"status": status, "ok": bool(record.get("ok")),
                   "error": record.get("error"),
                   "findings": len(record.get("findings") or [])}
        if status == "executed":
            self.tasks.mark_completed(task, summary)
        elif status in ("failed", "scope_refused"):
            self.tasks.mark_failed(task, summary)
        elif status == "skipped" and task.status not in (
                "completed", "failed") and not str(
                record.get("reason") or "").startswith("duplicate"):
            # A duplicate-skip must not downgrade the owner's outcome;
            # approval/budget skips close out the claimed task.
            self.tasks.mark_skipped(task, summary)
        if agent in self._agents:
            with self._lock:
                self._agents[agent]["tasks"] += 1
        self.send("task_result", agent or "unknown", "orchestrator",
                  {"tool": tool, "task_id": task.id, "status": status,
                   "ok": bool(record.get("ok")),
                   "findings": len(record.get("findings") or [])},
                  provenance=task.provenance)
        if status in ("failed", "scope_refused"):
            decision = self.recovery.decide(
                tool=tool, error=record.get("error"), status=status,
                attempt=max(1, task.attempts),
                attempted_tools=self.history.attempted_tools())
            self.send("recovery", "orchestrator", agent or "*",
                      {"tool": tool, "task_id": task.id,
                       **decision.to_dict()})
            return decision
        return None

    def snapshot(self) -> dict:
        with self._lock:
            agents = [dict(a) for a in self._agents.values()]
            version = self.version
        return {
            "assessment_id": self.assessment_id,
            "objective": self.objective, "target": self.target,
            "scope_summary": copy.deepcopy(self.scope_summary),
            "version": version, "created_at": self.created_at,
            "agents": sorted(agents, key=lambda a: a["agent"]),
            "findings": self.findings(),
            "assets": self.assets(),
            "tasks": [t.to_dict() for t in self.tasks.tasks()],
            "task_summary": self.tasks.summary(),
            "messages": [m.to_dict() for m in self.bus.messages()],
            "history": self.history.summary(),
            "budget": self.budget.snapshot(),
            "correlations": correlate_cross_agent(self.findings()),
        }


# ---------------------------------------------------------------------------
# Gated execution with recovery (the only executor here)
# ---------------------------------------------------------------------------

def execute_with_recovery(registry, ctx, steps, *, context=None,
                          specialist="", approval_callback=None,
                          memory=None) -> dict:
    """Execute steps via the policy gate, applying the recovery policy.

    Transient non-intrusive failures retry (fresh execution memory per
    attempt, but the shared task board/budget/history still apply, so
    retries are explicit, counted and capped).  Unavailable/unknown
    tools fall back to one rule-table alternative step when the caller
    supplied it in ``steps``.  Scope refusals and approval denials are
    never retried.  Every attempt consumes the global budget.
    """
    context = context or SharedAssessmentContext()
    recovery = context.recovery
    records, findings, decisions = [], [], []
    queue = [dict(s) for s in steps or []]
    attempts: dict[str, int] = {}
    scope_refused = False

    while queue and not scope_refused:
        step = queue.pop(0)
        tool = str(step["tool"])
        params = dict(step.get("params") or {})
        target = str(params.get("target") or context.target)
        attempt = attempts.get(tool.lower(), 0) + 1
        attempts[tool.lower()] = attempt

        from sentinel.agents.intelligence import AgentTask as _Task
        task, allowed, dup_reason = context.tasks.claim_for_execution(
            _Task(tool=tool, target=target, params=params,
                  assigned_agent=specialist, requested_by=specialist,
                  rationale=step.get("rationale", "")))
        if not allowed:
            record = {"specialist": specialist, "tool": tool,
                      "params": params, "intrusive": is_intrusive_tool(tool),
                      "rationale": step.get("rationale", ""),
                      "status": "skipped", "ok": False, "error": None,
                      "reason": dup_reason, "findings": []}
            records.append(record)
            context.record_step(record)
            continue
        if step.get("available", True) \
                and not context.budget.try_consume(agent=specialist,
                                                   tool=tool):
            record = {"specialist": specialist, "tool": tool,
                      "params": params, "intrusive": is_intrusive_tool(tool),
                      "rationale": step.get("rationale", ""),
                      "status": "skipped", "ok": False, "error": None,
                      "reason": context.budget.check(specialist, tool)
                                or "global step budget exhausted",
                      "findings": []}
            records.append(record)
            context.record_step(record)
            continue

        step_records, step_findings, _executed, refused = execute_steps(
            registry, ctx, [step], specialist=specialist, budget=1,
            memory=None if attempt > 1 else memory,
            approval_callback=approval_callback)
        record = step_records[0]
        records.append(record)
        findings.extend(step_findings)
        for finding in step_findings:
            context.add_finding(finding, agent=specialist, tool=tool)
        decision = context.record_step(record)
        if refused:
            scope_refused = True
            if decision is not None:
                decisions.append({"tool": tool, **decision.to_dict()})
            break
        if decision is None:
            continue
        decisions.append({"tool": tool, **decision.to_dict()})
        if decision.action == "retry" and decision.retry:
            # Explicit retry: same step, counted against budget/board.
            context.tasks._update(task.fingerprint, "pending")
            queue.insert(0, step)
        elif decision.action == "use_alternative":
            for alternative in decision.alternatives:
                if alternative.lower() in attempts:
                    continue
                alt_step = next(
                    (dict(s) for s in steps or []
                     if str(s.get("tool", "")).lower()
                     == alternative.lower()), None)
                if alt_step is not None:
                    # Drop the same planned step from the queue so the
                    # alternative runs once, as the recovery action.
                    queue[:] = [q for q in queue
                                if str(q.get("tool", "")).lower()
                                != alternative.lower()]
                    queue.insert(0, alt_step)
                    break
    return {"records": records, "findings": findings,
            "decisions": decisions, "scope_refused": scope_refused,
            "budget": context.budget.snapshot(),
            "task_summary": context.tasks.summary()}
