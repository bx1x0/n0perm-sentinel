"""SENTINEL core: scope, executor, registry, store, context, config."""
from sentinel.core.config import load_config, load_scope_file
from sentinel.core.context import ExecutionContext
from sentinel.core.executor import CapabilityError, ExecResult, Executor
from sentinel.core.models import Finding, ParamSpec, Severity, ToolResult, ToolSpec
from sentinel.core.registry import Registry, default_registry
from sentinel.core.scope import Scope, ScopeError
from sentinel.core.store import EvidenceStore

__all__ = [
    "CapabilityError",
    "EvidenceStore",
    "ExecResult",
    "ExecutionContext",
    "Executor",
    "Finding",
    "ParamSpec",
    "Registry",
    "Scope",
    "ScopeError",
    "Severity",
    "ToolResult",
    "ToolSpec",
    "default_registry",
    "load_config",
    "load_scope_file",
]
