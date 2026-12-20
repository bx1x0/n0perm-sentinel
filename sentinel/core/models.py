"""Core data models for N0PERM SENTINEL."""
from __future__ import annotations

import hashlib
import uuid
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}[self.value]

    @classmethod
    def coerce(cls, value) -> "Severity":
        if isinstance(value, cls):
            return value
        try:
            return cls(str(value).lower())
        except ValueError:
            return cls.INFO


@dataclass
class Finding:
    tool: str
    target: str
    title: str
    severity: Severity = Severity.INFO
    description: str = ""
    evidence: str = ""
    references: list = field(default_factory=list)
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:16])
    created_at: str = field(default_factory=_now)

    def __post_init__(self):
        self.severity = Severity.coerce(self.severity)
        self.evidence = str(self.evidence)[:8000]

    @property
    def fingerprint(self) -> str:
        raw = f"{self.tool}|{self.target}|{self.title}|{self.evidence[:500]}"
        return hashlib.sha256(raw.encode()).hexdigest()

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity.value
        d["fingerprint"] = self.fingerprint
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "Finding":
        d = {k: v for k, v in d.items() if k != "fingerprint"}
        return cls(**d)


@dataclass
class ParamSpec:
    name: str
    type: str = "string"  # string | integer | boolean
    required: bool = False
    default: object = None
    description: str = ""
    enum: list | None = None

    def json_schema(self) -> dict:
        t = {"string": "string", "integer": "integer", "boolean": "boolean"}[self.type]
        s = {"type": t, "description": self.description}
        if self.enum:
            s["enum"] = self.enum
        if self.default is not None:
            s["default"] = self.default
        return s


#: Authorization subject types. Every tool declares which subject
#: type(s) it acts on; the policy gate checks the concrete subject value
#: against the engagement scope before execution. See
#: ``sentinel.core.subjects`` and ``docs/AUTHORIZATION-SUBJECTS.md``.
SUBJECT_TYPES = (
    "domain", "ip", "cidr", "url", "cloud_account", "cloud_project",
    "organization", "username", "email", "repository", "api_endpoint",
    "interface", "local_artifact",
)


@dataclass(frozen=True)
class SubjectBinding:
    """One authorization subject a tool acts on.

    ``params`` names the parameter(s) carrying the subject value (first
    non-empty wins; a name need not be a declared tool parameter -- e.g.
    ``cloud_account`` is a subject-only parameter the registry preserves
    for the policy gate). ``types`` lists the subject types the value may
    be; the gate classifies the value and checks it against the matching
    engagement field. ``inline`` marks operator-supplied artifact values
    analyzed offline (a hash, a JWT): the value itself is the artifact,
    no engagement declaration is required, and the value is redacted
    from audit/decision output. Inline is only valid for offline tools.
    """

    params: tuple = ()
    types: tuple = ()
    inline: bool = False

    def __post_init__(self):
        params = (self.params,) if isinstance(self.params, str) \
            else tuple(self.params or ())
        types = (self.types,) if isinstance(self.types, str) \
            else tuple(self.types or ())
        object.__setattr__(self, "params", tuple(str(p) for p in params))
        object.__setattr__(
            self, "types", tuple(str(t).strip().lower() for t in types))
        object.__setattr__(self, "inline", bool(self.inline))

    @classmethod
    def coerce(cls, value) -> "SubjectBinding":
        if isinstance(value, cls):
            return value
        if isinstance(value, dict):
            return cls(params=value.get("params") or value.get("param") or (),
                       types=value.get("types") or value.get("type") or (),
                       inline=bool(value.get("inline", False)))
        if isinstance(value, (list, tuple)):
            # (params, types[, inline]) -- the assignment-table form.
            params = value[0] if len(value) > 0 else ()
            types = value[1] if len(value) > 1 else ()
            inline = bool(value[2]) if len(value) > 2 else False
            return cls(params=params, types=types, inline=inline)
        raise ValueError(f"invalid subject binding: {value!r}")

    def to_dict(self) -> dict:
        return {"params": list(self.params), "types": list(self.types),
                "inline": self.inline}


@dataclass
class ToolSpec:
    name: str
    category: str
    description: str
    kind: str  # builtin | external
    binary: str | None = None
    network: bool = False
    target_param: str | None = None
    params: list = field(default_factory=list)
    # Authorization subjects. Bundled tools get theirs from the
    # assignment table in sentinel.core.subjects at registration;
    # plugin/custom tools may declare them here directly.
    subjects: tuple = ()

    def __post_init__(self):
        self.subjects = tuple(
            SubjectBinding.coerce(s) for s in (self.subjects or ()))

    @property
    def subject_types(self) -> tuple:
        """All subject types this tool may act on, in declared order."""
        seen: list = []
        for binding in self.subjects:
            for subject_type in binding.types:
                if subject_type not in seen:
                    seen.append(subject_type)
        return tuple(seen)

    def input_schema(self) -> dict:
        properties = {p.name: p.json_schema() for p in self.params}
        # Subject-only parameters (cloud_account, local_artifact, ...)
        # are real inputs: the gate needs the value to authorize the run.
        for binding in self.subjects:
            for param in binding.params:
                if param not in properties:
                    properties[param] = {
                        "type": "string",
                        "description": (
                            "Authorization subject ("
                            + "/".join(binding.types)
                            + "); must be declared in the engagement scope"),
                    }
        return {
            "type": "object",
            "properties": properties,
            "required": [p.name for p in self.params if p.required],
        }


@dataclass
class ToolResult:
    tool: str
    target: str = ""
    ok: bool = True
    findings: list = field(default_factory=list)
    error: str | None = None
    duration: float = 0.0
    raw_output: str = ""
    metadata: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "tool": self.tool,
            "target": self.target,
            "ok": self.ok,
            "error": self.error,
            "duration": round(self.duration, 3),
            "findings": [f.to_dict() for f in self.findings],
            "metadata": self.metadata,
        }
