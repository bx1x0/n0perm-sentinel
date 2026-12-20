"""LLM provider catalogue, wire formats and HTTP transport .

Stdlib only.  Every provider is spoken to over HTTPS (loopback HTTP
allowed for Ollama / local custom endpoints) with the API key in a
header -- never in the URL, where it would land in logs.  Redirects
are not followed, so an ``Authorization`` header can never be bounced
to a different host.

The transport is injectable: ``transport(method, url, headers, body,
timeout) -> TransportResponse`` where ``body`` is bytes or ``None``.
Tests inject a mock; no test touches the network.
"""
from __future__ import annotations

import json
import socket
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field

from sentinel.llm.errors import LLMProviderError

__all__ = [
    "ProviderSpec",
    "PROVIDERS",
    "PROVIDER_ORDER",
    "ALIASES",
    "normalize_provider",
    "TransportResponse",
    "TransportError",
    "default_transport",
    "build_completion_request",
    "parse_completion",
    "build_health_request",
    "parse_model_ids",
    "provider_error_message",
    "RETRYABLE_STATUSES",
    "MAX_RESPONSE_BYTES",
]

MAX_RESPONSE_BYTES = 2_000_000
RETRYABLE_STATUSES = frozenset({408, 409, 425, 429, 500, 502, 503, 504})
_USER_AGENT = "n0perm-sentinel-llm/4.0 (+https://n0perm.com)"
ANTHROPIC_VERSION = "2023-06-01"


@dataclass(frozen=True)
class ProviderSpec:
    name: str
    display_name: str
    kind: str  # openai | anthropic | gemini | ollama (wire format)
    default_base_url: str | None
    default_model: str | None
    api_key_envs: tuple  # accepted env var names, first set wins
    requires_key: bool


PROVIDERS = {
    "openai": ProviderSpec(
        "openai", "OpenAI", "openai",
        "https://api.openai.com/v1", "gpt-4o-mini",
        ("OPENAI_API_KEY",), True),
    "anthropic": ProviderSpec(
        "anthropic", "Anthropic Claude", "anthropic",
        "https://api.anthropic.com/v1", "claude-3-5-haiku-latest",
        ("ANTHROPIC_API_KEY",), True),
    "gemini": ProviderSpec(
        "gemini", "Google Gemini", "gemini",
        "https://generativelanguage.googleapis.com/v1beta",
        "gemini-2.0-flash",
        ("GEMINI_API_KEY", "GOOGLE_API_KEY"), True),
    "groq": ProviderSpec(
        "groq", "Groq", "openai",
        "https://api.groq.com/openai/v1", "llama-3.3-70b-versatile",
        ("GROQ_API_KEY",), True),
    "openrouter": ProviderSpec(
        "openrouter", "OpenRouter", "openai",
        "https://openrouter.ai/api/v1", "openai/gpt-4o-mini",
        ("OPENROUTER_API_KEY",), True),
    "ollama": ProviderSpec(
        "ollama", "Ollama (local)", "ollama",
        "http://127.0.0.1:11434", "llama3.1",
        ("OLLAMA_API_KEY",), False),
    "custom": ProviderSpec(
        "custom", "Custom OpenAI-compatible", "openai",
        None, None,
        ("SENTINEL_LLM_CUSTOM_API_KEY", "CUSTOM_LLM_API_KEY"), False),
}
PROVIDER_ORDER = tuple(PROVIDERS)

ALIASES = {
    "claude": "anthropic",
    "google": "gemini",
    "google-gemini": "gemini",
    "openai-compatible": "custom",
    "openai_compatible": "custom",
}


def normalize_provider(name):
    """Canonical provider name or ``None`` when unknown."""
    if not isinstance(name, str):
        return None
    key = name.strip().lower()
    key = ALIASES.get(key, key)
    return key if key in PROVIDERS else None


# ---------------------------------------------------------------------------
# Transport
# ---------------------------------------------------------------------------

@dataclass
class TransportResponse:
    status: int
    headers: dict = field(default_factory=dict)
    body: bytes = b""

    def __post_init__(self):
        self.headers = {str(k).lower(): str(v)
                        for k, v in (self.headers or {}).items()}
        if isinstance(self.body, str):
            self.body = self.body.encode("utf-8")
        elif self.body is None:
            self.body = b""

    def json(self):
        """Parsed JSON body; raises LLMProviderError on bad JSON.
        The raw body is never included in the error."""
        try:
            data = json.loads(self.body.decode("utf-8", errors="replace"))
        except (ValueError, UnicodeDecodeError):
            raise LLMProviderError(
                "provider returned a non-JSON response",
                status=self.status, category="invalid_response") from None
        if not isinstance(data, dict):
            raise LLMProviderError(
                "provider returned an unexpected response shape",
                status=self.status, category="invalid_response")
        return data


class TransportError(Exception):
    """Network-level failure.  Messages are generic on purpose: URLs,
    headers and keys are never embedded."""

    def __init__(self, category, message, retryable=True):
        super().__init__(message)
        self.category = category
        self.retryable = bool(retryable)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # surfaces as HTTPError; auth never bounces hosts


def default_transport(method, url, headers, body, timeout):
    """urllib transport: no redirects, capped response, generic errors."""
    request = urllib.request.Request(
        url, data=body, method=method,
        headers=dict(headers or {}))
    opener = urllib.request.build_opener(_NoRedirect())
    try:
        with opener.open(request, timeout=timeout) as response:
            data = response.read(MAX_RESPONSE_BYTES + 1)
            status = int(response.status)
            resp_headers = dict(response.headers.items())
    except urllib.error.HTTPError as exc:
        try:
            data = exc.read(MAX_RESPONSE_BYTES + 1)
        except Exception:
            data = b""
        status = int(exc.code)
        resp_headers = dict(exc.headers.items()) if exc.headers else {}
    except (TimeoutError, socket.timeout):
        raise TransportError(
            "timeout", "provider request timed out") from None
    except urllib.error.URLError as exc:
        reason = getattr(exc, "reason", None)
        if isinstance(reason, (TimeoutError, socket.timeout)):
            raise TransportError(
                "timeout", "provider request timed out") from None
        raise TransportError(
            "connection_error",
            "could not connect to provider") from None
    except OSError:
        raise TransportError(
            "connection_error",
            "could not connect to provider") from None
    if len(data) > MAX_RESPONSE_BYTES:
        raise TransportError(
            "invalid_response", "provider response too large",
            retryable=False)
    return TransportResponse(status=status, headers=resp_headers,
                             body=data)


# ---------------------------------------------------------------------------
# Request building.  ``resolved`` is a config.ResolvedProvider (duck-typed
# here to avoid a circular import): .provider .model .base_url .api_key
# .extra_headers .spec
# ---------------------------------------------------------------------------

def _auth_headers(resolved) -> dict:
    headers = {"Content-Type": "application/json",
               "Accept": "application/json",
               "User-Agent": _USER_AGENT}
    kind = resolved.spec.kind
    key = resolved.api_key
    if kind == "anthropic":
        if key:
            headers["x-api-key"] = key
        headers["anthropic-version"] = ANTHROPIC_VERSION
    elif kind == "gemini":
        if key:
            headers["x-goog-api-key"] = key
    else:  # openai-compatible + ollama bearer
        if key:
            headers["Authorization"] = f"Bearer {key}"
    if resolved.provider == "openrouter":
        headers.setdefault("X-Title", "N0PERM SENTINEL")
    # Operator extra headers last, but config validation forbids them
    # from overriding auth/content headers.
    headers.update(resolved.extra_headers or {})
    return headers


def build_completion_request(resolved, system, user,
                             max_output_tokens, temperature=0.0):
    """Return ``(method, url, headers, body_dict)`` for a completion."""
    kind = resolved.spec.kind
    base = resolved.base_url.rstrip("/")
    headers = _auth_headers(resolved)
    if kind == "anthropic":
        url = f"{base}/messages"
        body = {
            "model": resolved.model,
            "max_tokens": int(max_output_tokens),
            "temperature": float(temperature),
            "system": system,
            "messages": [{"role": "user", "content": user}],
        }
    elif kind == "gemini":
        model = urllib.parse.quote(resolved.model, safe="")
        url = f"{base}/models/{model}:generateContent"
        body = {
            "systemInstruction": {"parts": [{"text": system}]},
            "contents": [{"role": "user",
                          "parts": [{"text": user}]}],
            "generationConfig": {
                "temperature": float(temperature),
                "maxOutputTokens": int(max_output_tokens),
            },
        }
    elif kind == "ollama":
        url = f"{base}/api/chat"
        body = {
            "model": resolved.model,
            "stream": False,
            "messages": [{"role": "system", "content": system},
                         {"role": "user", "content": user}],
            "options": {"temperature": float(temperature),
                        "num_predict": int(max_output_tokens)},
        }
    else:  # openai-compatible: openai, groq, openrouter, custom
        url = f"{base}/chat/completions"
        body = {
            "model": resolved.model,
            "temperature": float(temperature),
            "max_tokens": int(max_output_tokens),
            "messages": [{"role": "system", "content": system},
                         {"role": "user", "content": user}],
        }
    return "POST", url, headers, body


def build_health_request(resolved):
    """Cheap authenticated list-models request (no token spend)."""
    kind = resolved.spec.kind
    base = resolved.base_url.rstrip("/")
    headers = _auth_headers(resolved)
    headers.pop("Content-Type", None)
    if kind == "ollama":
        url = f"{base}/api/tags"
    else:
        url = f"{base}/models"
    return "GET", url, headers, None


# ---------------------------------------------------------------------------
# Response parsing
# ---------------------------------------------------------------------------

def _int_or_none(value):
    if isinstance(value, bool):
        return None
    try:
        number = int(value)
    except (TypeError, ValueError):
        return None
    return number if number >= 0 else None


def _usage(input_tokens, output_tokens, total_tokens=None):
    total = _int_or_none(total_tokens)
    if total is None and input_tokens is not None \
            and output_tokens is not None:
        total = input_tokens + output_tokens
    return {"input_tokens": input_tokens,
            "output_tokens": output_tokens,
            "total_tokens": total}


def _text_from_parts(parts):
    texts = []
    for part in parts or []:
        if isinstance(part, str):
            texts.append(part)
        elif isinstance(part, dict):
            if part.get("type") in (None, "text") \
                    and isinstance(part.get("text"), str):
                texts.append(part["text"])
    return "".join(texts)


def parse_completion(resolved, payload):
    """``(text, usage, reported_model, finish_reason)``.

    Raises LLMProviderError(invalid_response) on unexpected shapes;
    the payload itself is never echoed into the error.
    """
    kind = resolved.spec.kind
    try:
        if kind == "anthropic":
            text = _text_from_parts(payload.get("content"))
            usage_raw = payload.get("usage") or {}
            usage = _usage(_int_or_none(usage_raw.get("input_tokens")),
                           _int_or_none(usage_raw.get("output_tokens")))
            return text, usage, payload.get("model"), \
                payload.get("stop_reason")
        if kind == "gemini":
            candidates = payload.get("candidates") or []
            first = candidates[0] if candidates else {}
            content = first.get("content") or {}
            text = _text_from_parts(content.get("parts"))
            usage_raw = payload.get("usageMetadata") or {}
            usage = _usage(
                _int_or_none(usage_raw.get("promptTokenCount")),
                _int_or_none(usage_raw.get("candidatesTokenCount")),
                usage_raw.get("totalTokenCount"))
            return text, usage, payload.get("modelVersion"), \
                first.get("finishReason")
        if kind == "ollama":
            message = payload.get("message") or {}
            text = message.get("content") or ""
            usage = _usage(_int_or_none(payload.get("prompt_eval_count")),
                           _int_or_none(payload.get("eval_count")))
            return text, usage, payload.get("model"), \
                payload.get("done_reason")
        # openai-compatible
        choices = payload.get("choices") or []
        first = choices[0] if choices else {}
        message = first.get("message") or {}
        content = message.get("content")
        text = content if isinstance(content, str) \
            else _text_from_parts(content)
        usage_raw = payload.get("usage") or {}
        usage = _usage(_int_or_none(usage_raw.get("prompt_tokens")),
                       _int_or_none(usage_raw.get("completion_tokens")),
                       usage_raw.get("total_tokens"))
        return text, usage, payload.get("model"), \
            first.get("finish_reason")
    except LLMProviderError:
        raise
    except Exception:
        raise LLMProviderError(
            "provider returned an unexpected response shape",
            category="invalid_response") from None


def parse_model_ids(resolved, payload):
    """Model ids from a health/list response, or ``None`` when the
    shape is unrecognised (availability then stays unknown)."""
    kind = resolved.spec.kind
    try:
        if kind == "ollama":
            models = payload.get("models")
            if not isinstance(models, list):
                return None
            return [str(m.get("name") or m.get("model"))
                    for m in models if isinstance(m, dict)
                    and (m.get("name") or m.get("model"))]
        if kind == "gemini":
            models = payload.get("models")
            if not isinstance(models, list):
                return None
            ids = []
            for entry in models:
                if isinstance(entry, dict) and entry.get("name"):
                    name = str(entry["name"])
                    ids.append(name[len("models/"):]
                               if name.startswith("models/") else name)
            return ids
        data = payload.get("data")
        if not isinstance(data, list):
            return None
        return [str(entry["id"]) for entry in data
                if isinstance(entry, dict) and entry.get("id")]
    except Exception:
        return None


def provider_error_message(payload):
    """Best-effort provider error message (caller MUST redact and
    truncate before showing it)."""
    if not isinstance(payload, dict):
        return ""
    error = payload.get("error")
    if isinstance(error, dict):
        for key in ("message", "code", "type", "status"):
            if error.get(key):
                return str(error[key])
    if isinstance(error, str):
        return error
    if payload.get("message"):
        return str(payload["message"])
    return ""
