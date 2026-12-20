"""Adapter base classes. Provided by contract; teams subclass these."""
from __future__ import annotations

import time
from urllib.parse import urlparse

from sentinel.core.models import Finding, Severity, ToolResult, ToolSpec


def get_str(params: dict, name: str, default: str = "") -> str:
    v = params.get(name, default)
    return "" if v is None else str(v)


def get_int(params: dict, name: str, default: int = 0) -> int:
    v = params.get(name, default)
    return int(v)


def get_bool(params: dict, name: str, default: bool = False) -> bool:
    v = params.get(name, default)
    if isinstance(v, str):
        return v.lower() in ("1", "true", "yes", "on")
    return bool(v)


def safe_target(value: str, *, url: bool = False) -> str:
    """Reject flag-injection and malformed targets. Returns cleaned value."""
    v = str(value).strip()
    if not v:
        raise ValueError("target is empty")
    if v.startswith("-"):
        raise ValueError(f"target must not start with '-': {v!r}")
    if any(c in v for c in " \t\n\r;|&$`\\\"'<>"):
        raise ValueError(f"target contains illegal characters: {v!r}")
    if url:
        p = urlparse(v)
        if p.scheme not in ("http", "https") or not p.hostname:
            raise ValueError(f"target must be an http(s) URL: {v!r}")
    return v


class BaseAdapter:
    spec: ToolSpec

    @property
    def name(self) -> str:
        return self.spec.name

    def execute(self, ctx, params: dict) -> ToolResult:
        raise NotImplementedError

    def finding(self, target, title, severity=Severity.INFO, description="",
                evidence="", references=None) -> Finding:
        return Finding(tool=self.spec.name, target=str(target), title=title,
                       severity=severity, description=description,
                       evidence=evidence, references=references or [])


class BuiltinAdapter(BaseAdapter):
    def run_local(self, ctx, params: dict) -> list:
        raise NotImplementedError

    def execute(self, ctx, params: dict) -> ToolResult:
        target = str(params.get(self.spec.target_param, "")) if self.spec.target_param else ""
        start = time.time()
        findings = self.run_local(ctx, params)
        return ToolResult(tool=self.spec.name, target=target, ok=True,
                          findings=findings, duration=time.time() - start)


def _redact_argv(argv: list) -> list:
    """Mask credential values in argv before they reach metadata/logs/reports."""
    secret_flags = {"-p", "-P", "--password", "-password", "--pass", "-c"}
    out, mask_next = [], False
    for i, a in enumerate(argv):
        if mask_next:
            out.append("***")
            mask_next = False
            continue
        if a in secret_flags and i > 0:
            out.append(a)
            mask_next = True
            continue
        if "=" in a and any(k in a.split("=", 1)[0].lower()
                            for k in ("pass", "secret", "token")):
            out.append(a.split("=", 1)[0] + "=***")
            continue
        out.append(a)
    return out


class ExternalAdapter(BaseAdapter):
    def build_argv(self, params: dict) -> list:
        raise NotImplementedError

    def parse(self, output: str, params: dict) -> list:
        raise NotImplementedError

    def execute(self, ctx, params: dict) -> ToolResult:
        from sentinel.core.executor import CapabilityError

        target = str(params.get(self.spec.target_param, "")) if self.spec.target_param else ""
        argv = self.build_argv(params)
        if not argv or argv[0] != self.spec.binary:
            argv = [self.spec.binary] + list(argv)
        start = time.time()
        try:
            res = ctx.executor.run(argv, timeout=ctx.timeout)
        except CapabilityError:
            return ToolResult(tool=self.spec.name, target=target, ok=False,
                              error=f"tool not installed: {self.spec.binary}",
                              duration=time.time() - start,
                              metadata={"argv": _redact_argv(argv)})
        output = (res.stdout or "") + (("\n" + res.stderr) if res.stderr else "")
        findings = self.parse(res.stdout or "", params)
        return ToolResult(
            tool=self.spec.name, target=target, ok=not res.timed_out,
            findings=findings,
            error="timed out" if res.timed_out else None,
            duration=time.time() - start,
            raw_output=output[:20000],
            metadata={"argv": _redact_argv(argv), "returncode": res.returncode,
                      "truncated": res.truncated, "timed_out": res.timed_out},
        )
