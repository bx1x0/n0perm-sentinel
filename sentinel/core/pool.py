"""Concurrent tool execution with a per-job scope re-check.

Jobs run on a thread pool, but authorization is *re-checked inside the
worker, immediately before execution* -- not when the job was queued.
A scope that was narrowed (or a target that was swapped) between
queueing and execution therefore still fails closed. The registry's own
scope gate remains as the second line of defence.

Each job gets a fresh context from ``ctx_factory`` so per-run state
(executor, store handles, timeout) is never shared across threads
unless the factory deliberately shares a thread-safe store. For
rate-limit budgets/concurrency to bind across the pool, the factory
should share one ``rate_limiter`` service across contexts (the
CLI/MCP/dashboard entrypoint contexts already do); authorization
subjects are checked at the registry gate for every job regardless.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

from sentinel.core.models import ToolResult

__all__ = ["run_tools_concurrent", "MAX_WORKERS"]

MAX_WORKERS = 64


def _normalize_job(job):
    """Accept {"tool"/"name": ..., "params": {...}} or (tool, params)."""
    if isinstance(job, dict):
        tool = job.get("tool", job.get("name"))
        params = job.get("params") or {}
    elif isinstance(job, (list, tuple)) and len(job) == 2:
        tool, params = job
        params = params or {}
    else:
        return None, None, f"invalid job: {job!r}"
    if not isinstance(tool, str) or not tool:
        return None, None, f"invalid job tool: {tool!r}"
    if not isinstance(params, dict):
        return tool, None, "job params must be an object"
    return tool, dict(params), None


def _run_one(registry, ctx_factory, job) -> ToolResult:
    tool, params, error = _normalize_job(job)
    if error is not None:
        return ToolResult(tool=str(tool or ""), ok=False, error=error)
    try:
        ctx = ctx_factory()
    except Exception as exc:
        return ToolResult(tool=tool, ok=False,
                          error=f"context factory failed: "
                                f"{type(exc).__name__}: {exc}")
    if ctx is None:
        return ToolResult(tool=tool, ok=False,
                          error="context factory returned None")

    # Scope re-check at execution time (fail closed on any error).
    adapter = None
    get = getattr(registry, "get", None)
    if callable(get):
        try:
            adapter = get(tool)
        except Exception:
            adapter = None
    spec = getattr(adapter, "spec", None) if adapter is not None else None
    if spec is not None and getattr(spec, "network", False) \
            and getattr(spec, "target_param", None):
        target = params.get(spec.target_param)
        target_str = "" if target is None else str(target)
        try:
            ctx.scope.require(target_str)
        except Exception:
            result = ToolResult(tool=tool, target=target_str, ok=False,
                                error=f"out of scope: {target_str}")
            try:
                ctx.record(result)
            except Exception:
                pass  # audit failure must not mask the refusal
            return result

    try:
        result = registry.run_tool(tool, ctx, params)
    except Exception as exc:  # registry contract says never raise; be safe
        return ToolResult(tool=tool, ok=False,
                          error=f"{type(exc).__name__}: {exc}")
    if not isinstance(result, ToolResult):
        return ToolResult(tool=tool, ok=False,
                          error=f"registry returned invalid result: "
                                f"{type(result).__name__}")
    return result


def run_tools_concurrent(registry, ctx_factory, jobs, max_workers=4) -> list:
    """Run ``jobs`` concurrently; returns ToolResults in job order.

    ``jobs`` items are ``{"tool": name, "params": {...}}`` dicts (or
    ``(name, params)`` tuples). A malformed or refused job yields an
    ``ok=False`` ToolResult in its slot; it never aborts the batch.
    """
    if registry is None or not callable(getattr(registry, "run_tool", None)):
        raise ValueError("registry must provide run_tool()")
    if not callable(ctx_factory):
        raise ValueError("ctx_factory must be callable")
    if isinstance(max_workers, bool) or not isinstance(max_workers, int) \
            or not (1 <= max_workers <= MAX_WORKERS):
        raise ValueError(f"max_workers must be an integer in [1, {MAX_WORKERS}]")
    jobs = list(jobs or [])
    if not jobs:
        return []
    workers = min(max_workers, len(jobs))
    with ThreadPoolExecutor(max_workers=workers,
                            thread_name_prefix="sentinel-pool") as pool:
        futures = [pool.submit(_run_one, registry, ctx_factory, job)
                   for job in jobs]
        # .result() in submission order preserves job order; _run_one
        # converts every failure into a ToolResult, so this never raises
        # for job-level problems.
        return [future.result() for future in futures]
