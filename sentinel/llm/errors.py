"""LLM errors and secret redaction.

Hard rule: an API key value must never appear in an exception message,
a log line, a status/list payload, or CLI output.  Every error message
that could contain provider- or transport-supplied text is passed
through :func:`redact_secrets` with the configured secret values, plus
pattern-based redaction for credential shapes we were not handed.
"""
from __future__ import annotations

import re

__all__ = [
    "LLMError",
    "LLMConfigError",
    "LLMNotConfigured",
    "LLMBudgetExceeded",
    "LLMProviderError",
    "redact_secrets",
]

# Credential shapes that must never survive into output, even when the
# exact configured value is unknown (e.g. a provider echoing a key back
# in its error body).
_PATTERNS = (
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(r"(?i)\b(?:x-api-key|x-goog-api-key|api[_-]?key|"
               r"authorization)\s*[:=]\s*\S+"),
    re.compile(r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{8,}"),
    re.compile(r"\bAIza[A-Za-z0-9_-]{10,}"),
    re.compile(r"\bgsk_[A-Za-z0-9_-]{8,}"),
    re.compile(r"\bsk-or-[A-Za-z0-9_-]{8,}"),
)


def redact_secrets(text, secrets=()) -> str:
    """Return ``text`` with every known secret and credential shape
    replaced by ``[redacted]``.  Short/empty secrets are ignored so a
    2-character value cannot blank out ordinary prose."""
    out = "" if text is None else str(text)
    for secret in secrets or ():
        if secret and len(str(secret)) >= 4:
            out = out.replace(str(secret), "[redacted]")
    for pattern in _PATTERNS:
        out = pattern.sub("[redacted]", out)
    return out


class LLMError(Exception):
    """Base class.  ``category`` is a stable machine-readable code."""

    category = "llm_error"

    def __init__(self, message, *, category=None):
        super().__init__(message)
        if category:
            self.category = category


class LLMConfigError(LLMError, ValueError):
    """Invalid LLM configuration (never echoes the offending value when
    it could be a credential)."""

    category = "config_error"


class LLMNotConfigured(LLMError):
    """No provider in the chain is configured.  This is the normal
    MCP-only / rule-only mode, not a failure of the platform."""

    category = "not_configured"


class LLMBudgetExceeded(LLMError):
    """A request/token/cost budget would be exceeded.  Budget errors
    never fall back to another provider to evade the limit (a cheaper
    fallback that fits *within* the same budget is allowed)."""

    category = "budget_exceeded"


class LLMProviderError(LLMError):
    """A provider request failed after retries/fallback."""

    category = "provider_error"

    def __init__(self, message, *, provider=None, status=None,
                 category=None, retryable=False, attempts=None):
        super().__init__(message, category=category)
        self.provider = provider
        self.status = status
        self.retryable = bool(retryable)
        self.attempts = list(attempts or [])
