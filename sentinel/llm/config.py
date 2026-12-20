"""LLM configuration: environment + JSON config file.

Precedence (highest first): role env > provider env > role file >
provider file section > global env > global file > provider defaults.
A global model/base-url only applies to the primary provider, never
leaks onto fallback providers.

Secrets: API keys come from the environment (preferred) or from a
config file that is not group/other-readable on POSIX (``chmod 600``;
enforced when the file actually contains a key).  ``api_key_env`` in
the file names an env var instead of embedding the value.  Key values
are stored with ``repr=False`` and only ever surface as
``key_present`` / ``key_source`` in public dicts.

No provider selected and no key in the environment means *not
configured*: the platform stays in MCP-only / rule-only mode.  Ollama
and custom endpoints are never auto-selected (they need no key, so
auto-selecting them would silently enable network calls).

Config file discovery: explicit path > ``SENTINEL_LLM_CONFIG`` >
``./sentinel-llm.json`` > ``~/.sentinel/llm.json``.

Example file::

    {
      "provider": "anthropic",
      "fallback": ["groq", {"provider": "ollama", "model": "llama3.1"}],
      "roles": {
        "orchestrator": {"provider": "anthropic",
                         "model": "claude-3-5-sonnet-latest"},
        "specialist":   {"provider": "groq",
                         "model": "llama-3.3-70b-versatile"}
      },
      "providers": {
        "custom": {"base_url": "https://llm.example.com/v1",
                   "model": "my-model",
                   "api_key_env": "MY_LLM_KEY"}
      },
      "timeout_seconds": 30,
      "max_retries": 2,
      "budgets": {"max_requests": 200, "max_total_tokens": 500000,
                  "max_cost_usd": 10.0},
      "pricing": {"custom": {"my-model": {"input_per_1m": 1.0,
                                          "output_per_1m": 2.0}}}
    }
"""
from __future__ import annotations

import json
import os
import re
import stat
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from sentinel.llm.errors import LLMConfigError
from sentinel.llm.providers import PROVIDERS, PROVIDER_ORDER, \
    normalize_provider

__all__ = [
    "ResolvedProvider",
    "LLMConfig",
    "load_llm_config",
    "discover_config_path",
    "ROLES",
]

ROLES = ("orchestrator", "specialist")

_MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,199}$")
_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9-]+$")
_FORBIDDEN_HEADERS = frozenset({
    "authorization", "x-api-key", "x-goog-api-key", "content-type",
    "content-length", "host",
})
_TOP_KEYS = frozenset({
    "provider", "model", "base_url", "fallback", "roles", "providers",
    "timeout_seconds", "health_timeout_seconds", "max_retries",
    "retry_base_delay_seconds", "max_output_tokens", "budgets",
    "pricing", "enabled",
})
_PROVIDER_KEYS = frozenset({
    "provider", "model", "base_url", "api_key", "api_key_env",
    "extra_headers",
})
_BUDGET_KEYS = frozenset({"max_requests", "max_total_tokens",
                          "max_cost_usd"})
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


@dataclass
class ResolvedProvider:
    """One fully-resolved provider slot.  ``api_key`` never reprs."""

    provider: str
    model: str | None
    base_url: str | None
    api_key: str | None = field(default=None, repr=False)
    key_source: str = "none"  # env | config | none
    key_env_name: str | None = None
    extra_headers: dict = field(default_factory=dict, repr=False)

    @property
    def spec(self):
        return PROVIDERS[self.provider]

    @property
    def key_present(self) -> bool:
        return bool(self.api_key)

    @property
    def missing(self) -> list:
        """What prevents this slot from being used (names, not values)."""
        missing = []
        if self.spec.requires_key and not self.api_key:
            missing.append("api_key")
        if not self.model:
            missing.append("model")
        if not self.base_url:
            missing.append("base_url")
        return missing

    @property
    def configured(self) -> bool:
        return not self.missing

    def public_dict(self) -> dict:
        """Masked view: presence/source only, never the key value."""
        return {
            "provider": self.provider,
            "display_name": self.spec.display_name,
            "model": self.model,
            "base_url": self.base_url,
            "requires_key": self.spec.requires_key,
            "key_present": self.key_present,
            "key_source": self.key_source,
            "key_env": self.key_env_name,
            "configured": self.configured,
            "missing": self.missing,
            "extra_header_names": sorted(self.extra_headers or {}),
        }


@dataclass
class LLMConfig:
    primary: ResolvedProvider | None = None
    roles: dict = field(default_factory=dict)      # role -> Resolved
    fallback: list = field(default_factory=list)   # [Resolved]
    catalog: dict = field(default_factory=dict)    # provider -> Resolved
    timeout_seconds: float = 30.0
    health_timeout_seconds: float = 10.0
    max_retries: int = 2
    retry_base_delay_seconds: float = 0.5
    max_output_tokens: int = 1024
    budgets: dict = field(default_factory=dict)
    pricing_overrides: dict = field(default_factory=dict)
    enabled: bool = True
    source_path: str | None = None
    _secrets: tuple = field(default_factory=tuple, repr=False)

    @property
    def secrets(self) -> tuple:
        return self._secrets

    def chain(self, role=None) -> list:
        """Ordered provider slots for a role: role/primary first, then
        the fallback chain (exact duplicates removed)."""
        head = None
        if role:
            if role not in ROLES:
                raise LLMConfigError(
                    f"unknown LLM role: {role!r} "
                    f"(available: {', '.join(ROLES)})")
            head = self.roles.get(role) or self.primary
        else:
            head = self.primary
        slots = []
        seen = set()
        for slot in [head, *self.fallback]:
            if slot is None:
                continue
            identity = (slot.provider, slot.model, slot.base_url)
            if identity in seen:
                continue
            seen.add(identity)
            slots.append(slot)
        return slots

    def configured_chain(self, role=None) -> list:
        if not self.enabled:
            return []
        return [s for s in self.chain(role) if s.configured]

    def is_configured(self, role=None) -> bool:
        return bool(self.configured_chain(role))

    def public_status(self) -> dict:
        """Masked status for CLI/dashboard.  Contains no key values."""
        return {
            "enabled": self.enabled,
            "configured": self.is_configured(),
            "mcp_only": not self.is_configured(),
            "advisory_only": True,
            "config_source": self.source_path,
            "primary": self.primary.public_dict()
            if self.primary else None,
            "roles": {role: slot.public_dict()
                      for role, slot in sorted(self.roles.items())},
            "fallback": [slot.public_dict() for slot in self.fallback],
            "timeout_seconds": self.timeout_seconds,
            "health_timeout_seconds": self.health_timeout_seconds,
            "max_retries": self.max_retries,
            "max_output_tokens": self.max_output_tokens,
            "budgets": dict(self.budgets),
        }

    def provider_catalog(self) -> list:
        """Every known provider with masked configuration state."""
        selected = {s.provider for s in self.chain()}
        selected.update(s.provider for s in self.roles.values())
        rows = []
        for name in PROVIDER_ORDER:
            slot = self.catalog[name]
            row = slot.public_dict()
            row["default_model"] = slot.spec.default_model
            row["default_base_url"] = slot.spec.default_base_url
            row["api_key_envs"] = list(slot.spec.api_key_envs)
            row["selected"] = name in selected
            rows.append(row)
        return rows


# ---------------------------------------------------------------------------
# Validation helpers (error messages name the setting, never the value
# when the value could be a credential).
# ---------------------------------------------------------------------------

def _validate_model(model, where):
    if model is None:
        return None
    if not isinstance(model, str) or not _MODEL_RE.match(model.strip()):
        raise LLMConfigError(f"invalid model name in {where}")
    return model.strip()


def _validate_base_url(url, where):
    if url is None:
        return None
    if not isinstance(url, str) or not url.strip():
        raise LLMConfigError(f"invalid base_url in {where}")
    url = url.strip().rstrip("/")
    parsed = urlparse(url)
    if parsed.scheme not in ("https", "http") or not parsed.hostname:
        raise LLMConfigError(
            f"base_url in {where} must be an http(s) URL with a host")
    if parsed.username or parsed.password:
        raise LLMConfigError(
            f"base_url in {where} must not embed credentials; "
            "use the API key settings instead")
    if parsed.fragment:
        raise LLMConfigError(f"base_url in {where} must not have a fragment")
    if parsed.scheme == "http" \
            and parsed.hostname.lower() not in _LOOPBACK_HOSTS:
        raise LLMConfigError(
            f"base_url in {where} uses plain http to a non-loopback "
            "host; API keys require https")
    return url


def _validate_extra_headers(headers, where):
    if headers is None:
        return {}
    if not isinstance(headers, dict):
        raise LLMConfigError(f"extra_headers in {where} must be an object")
    clean = {}
    for name, value in headers.items():
        if not isinstance(name, str) or not _HEADER_NAME_RE.match(name):
            raise LLMConfigError(f"invalid header name in {where}")
        if name.lower() in _FORBIDDEN_HEADERS:
            raise LLMConfigError(
                f"extra_headers in {where} must not override {name}")
        if not isinstance(value, str) or "\r" in value or "\n" in value \
                or len(value) > 512:
            raise LLMConfigError(
                f"invalid header value for {name} in {where}")
        clean[name] = value
    return clean


def _check_keys(mapping, allowed, where):
    unknown = sorted(set(mapping) - allowed)
    if unknown:
        raise LLMConfigError(
            f"unknown key(s) in {where}: {', '.join(unknown)}")


def _number(value, where, *, minimum, maximum, integer=False):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise LLMConfigError(f"{where} must be a number")
    if integer and int(value) != value:
        raise LLMConfigError(f"{where} must be an integer")
    if not (minimum <= value <= maximum):
        raise LLMConfigError(
            f"{where} must be between {minimum} and {maximum}")
    return int(value) if integer else float(value)


def _env_number(env, name, *, minimum, maximum, integer=False):
    raw = env.get(name)
    if raw is None or str(raw).strip() == "":
        return None
    try:
        value = int(raw) if integer else float(raw)
    except (TypeError, ValueError):
        raise LLMConfigError(f"{name} must be a number") from None
    return _number(value, name, minimum=minimum, maximum=maximum,
                   integer=integer)


def _env_bool(env, name):
    raw = env.get(name)
    if raw is None or str(raw).strip() == "":
        return None
    lowered = str(raw).strip().lower()
    if lowered in ("1", "true", "yes", "on"):
        return True
    if lowered in ("0", "false", "no", "off"):
        return False
    raise LLMConfigError(f"{name} must be a boolean (1/0, true/false)")


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------

def discover_config_path(env):
    explicit = env.get("SENTINEL_LLM_CONFIG")
    if explicit:
        return Path(explicit), True
    for candidate in (Path.cwd() / "sentinel-llm.json",
                      Path.home() / ".sentinel" / "llm.json"):
        if candidate.is_file():
            return candidate, False
    return None, False


def _read_config_file(path):
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise LLMConfigError(
            f"cannot read LLM config file {path}: "
            f"{exc.strerror or 'read error'}") from None
    try:
        data = json.loads(raw)
    except ValueError:
        # Never echo file content: it may contain a key.
        raise LLMConfigError(
            f"LLM config file {path} is not valid JSON") from None
    if not isinstance(data, dict):
        raise LLMConfigError(
            f"LLM config file {path} must contain a JSON object")
    _check_keys(data, _TOP_KEYS, "LLM config")
    if _contains_api_key(data) and os.name == "posix":
        mode = stat.S_IMODE(path.stat().st_mode)
        if mode & 0o077:
            raise LLMConfigError(
                f"LLM config file {path} contains an api_key but is "
                "group/other-readable; chmod 600 it or move the key "
                "to an environment variable")
    return data


def _contains_api_key(data) -> bool:
    providers = data.get("providers")
    if isinstance(providers, dict):
        return any(isinstance(v, dict) and v.get("api_key")
                   for v in providers.values())
    return False


def load_llm_config(config_path=None, env=None, discover=True) -> LLMConfig:
    """Resolve LLM configuration from env + optional JSON file.

    ``env`` defaults to ``os.environ``; pass a dict in tests.
    ``discover=False`` skips config-file auto-discovery (an explicit
    ``config_path`` / ``SENTINEL_LLM_CONFIG`` is still honoured and
    must exist).
    """
    env = dict(os.environ if env is None else env)
    file_data = {}
    source_path = None
    if config_path is not None:
        path = Path(config_path)
        if not path.is_file():
            raise LLMConfigError(f"LLM config file not found: {path}")
        file_data = _read_config_file(path)
        source_path = str(path)
    elif discover or env.get("SENTINEL_LLM_CONFIG"):
        path, explicit = discover_config_path(env)
        if path is not None:
            if explicit and not path.is_file():
                raise LLMConfigError(
                    f"LLM config file not found: {path}")
            file_data = _read_config_file(path)
            source_path = str(path)

    providers_file = file_data.get("providers") or {}
    if not isinstance(providers_file, dict):
        raise LLMConfigError("providers in LLM config must be an object")
    for name, section in providers_file.items():
        if normalize_provider(name) is None:
            raise LLMConfigError(f"unknown provider in LLM config: {name}")
        if not isinstance(section, dict):
            raise LLMConfigError(
                f"providers.{name} in LLM config must be an object")
        _check_keys(section, _PROVIDER_KEYS, f"providers.{name}")

    secrets = []

    def resolve(provider, *, model_override=None, base_override=None,
                apply_global=False):
        """Build one ResolvedProvider with full precedence."""
        spec = PROVIDERS[provider]
        section = {}
        for name, value in providers_file.items():
            if normalize_provider(name) == provider:
                section = value
        env_prefix = f"SENTINEL_LLM_{provider.upper()}_"

        model = model_override
        if model is None:
            model = env.get(env_prefix + "MODEL") or section.get("model")
        if model is None and apply_global:
            model = env.get("SENTINEL_LLM_MODEL") \
                or file_data.get("model")
        if model is None:
            model = spec.default_model
        model = _validate_model(model, f"{provider} model")
        if provider == "gemini" and model and model.startswith("models/"):
            model = model[len("models/"):]

        base_url = base_override
        if base_url is None:
            base_url = env.get(env_prefix + "BASE_URL") \
                or section.get("base_url")
        if base_url is None and apply_global:
            base_url = env.get("SENTINEL_LLM_BASE_URL") \
                or file_data.get("base_url")
        if base_url is None:
            base_url = spec.default_base_url
        base_url = _validate_base_url(base_url, f"{provider} base_url")

        # Key: provider env override > api_key_env target > standard
        # env names > config file value.
        api_key = None
        key_source = "none"
        key_env_name = None
        candidates = [env_prefix + "API_KEY"]
        api_key_env = section.get("api_key_env")
        if api_key_env is not None:
            if not isinstance(api_key_env, str) \
                    or not _ENV_NAME_RE.match(api_key_env):
                raise LLMConfigError(
                    f"invalid api_key_env for provider {provider}")
            candidates.append(api_key_env)
        candidates.extend(spec.api_key_envs)
        for candidate in candidates:
            value = env.get(candidate)
            if value and str(value).strip():
                api_key = str(value).strip()
                key_source = "env"
                key_env_name = candidate
                break
        if api_key is None and section.get("api_key"):
            if not isinstance(section["api_key"], str):
                raise LLMConfigError(
                    f"api_key for provider {provider} must be a string")
            api_key = section["api_key"].strip() or None
            if api_key:
                key_source = "config"
        if api_key:
            secrets.append(api_key)

        extra_headers = _validate_extra_headers(
            section.get("extra_headers"), f"providers.{provider}")
        return ResolvedProvider(
            provider=provider, model=model, base_url=base_url,
            api_key=api_key, key_source=key_source,
            key_env_name=key_env_name, extra_headers=extra_headers)

    # Catalogue slots (for `llm list`): provider-level resolution only.
    catalog = {name: resolve(name) for name in PROVIDER_ORDER}

    enabled = _env_bool(env, "SENTINEL_LLM_ENABLED")
    if enabled is None:
        enabled = file_data.get("enabled", True)
        if not isinstance(enabled, bool):
            raise LLMConfigError("enabled in LLM config must be true/false")

    # Primary selection: env > file > auto-detect first keyed provider.
    primary_name = env.get("SENTINEL_LLM_PROVIDER") \
        or file_data.get("provider")
    primary = None
    if primary_name:
        canonical = normalize_provider(str(primary_name))
        if canonical is None:
            raise LLMConfigError(
                f"unknown LLM provider: {primary_name} (available: "
                f"{', '.join(PROVIDER_ORDER)})")
        primary = resolve(canonical, apply_global=True)
    else:
        for name in PROVIDER_ORDER:
            slot = catalog[name]
            if slot.spec.requires_key and slot.key_present \
                    and slot.configured:
                primary = resolve(name, apply_global=True)
                break

    # Roles: separate orchestrator / specialist selection.
    roles_file = file_data.get("roles") or {}
    if not isinstance(roles_file, dict):
        raise LLMConfigError("roles in LLM config must be an object")
    _check_keys(roles_file, frozenset(ROLES), "roles")
    roles = {}
    for role in ROLES:
        section = roles_file.get(role) or {}
        if not isinstance(section, dict):
            raise LLMConfigError(f"roles.{role} must be an object")
        _check_keys(section, _PROVIDER_KEYS, f"roles.{role}")
        env_prefix = f"SENTINEL_LLM_{role.upper()}_"
        role_provider = env.get(env_prefix + "PROVIDER") \
            or section.get("provider")
        role_model = env.get(env_prefix + "MODEL") or section.get("model")
        role_base = env.get(env_prefix + "BASE_URL") \
            or section.get("base_url")
        if role_provider is None and role_model is None \
                and role_base is None:
            continue
        if role_provider is None:
            if primary is None:
                raise LLMConfigError(
                    f"roles.{role} sets a model/base_url but no "
                    "provider is selected")
            role_provider = primary.provider
        canonical = normalize_provider(str(role_provider))
        if canonical is None:
            raise LLMConfigError(
                f"unknown LLM provider for role {role}: {role_provider}")
        roles[role] = resolve(canonical, model_override=role_model,
                              base_override=role_base)

    # Fallback chain: env comma list > file list (strings or objects).
    fallback = []
    fallback_env = env.get("SENTINEL_LLM_FALLBACK")
    if fallback_env and str(fallback_env).strip():
        entries = [part.strip() for part in str(fallback_env).split(",")
                   if part.strip()]
    else:
        entries = file_data.get("fallback") or []
        if not isinstance(entries, list):
            raise LLMConfigError("fallback in LLM config must be a list")
    for entry in entries:
        if isinstance(entry, str):
            canonical = normalize_provider(entry)
            if canonical is None:
                raise LLMConfigError(
                    f"unknown fallback LLM provider: {entry}")
            fallback.append(resolve(canonical))
        elif isinstance(entry, dict):
            _check_keys(entry, _PROVIDER_KEYS, "fallback entry")
            canonical = normalize_provider(str(entry.get("provider", "")))
            if canonical is None:
                raise LLMConfigError(
                    "fallback entry has an unknown provider")
            fallback.append(resolve(
                canonical, model_override=entry.get("model"),
                base_override=entry.get("base_url")))
        else:
            raise LLMConfigError(
                "fallback entries must be provider names or objects")

    budgets = {}
    budgets_file = file_data.get("budgets") or {}
    if not isinstance(budgets_file, dict):
        raise LLMConfigError("budgets in LLM config must be an object")
    _check_keys(budgets_file, _BUDGET_KEYS, "budgets")
    for key, env_name, integer in (
            ("max_requests", "SENTINEL_LLM_MAX_REQUESTS", True),
            ("max_total_tokens", "SENTINEL_LLM_MAX_TOKENS", True),
            ("max_cost_usd", "SENTINEL_LLM_MAX_COST_USD", False)):
        value = _env_number(env, env_name, minimum=0,
                            maximum=10**12, integer=integer)
        if value is None and key in budgets_file:
            value = _number(budgets_file[key], f"budgets.{key}",
                            minimum=0, maximum=10**12, integer=integer)
        if value is not None:
            if value <= 0:
                raise LLMConfigError(f"budgets.{key} must be positive")
            budgets[key] = value

    pricing_overrides = file_data.get("pricing") or {}
    if not isinstance(pricing_overrides, dict):
        raise LLMConfigError("pricing in LLM config must be an object")
    _validate_pricing(pricing_overrides)

    def setting(env_name, file_key, default, minimum, maximum,
                integer=False):
        value = _env_number(env, env_name, minimum=minimum,
                            maximum=maximum, integer=integer)
        if value is not None:
            return value
        if file_key in file_data:
            return _number(file_data[file_key], file_key,
                           minimum=minimum, maximum=maximum,
                           integer=integer)
        return default

    return LLMConfig(
        primary=primary,
        roles=roles,
        fallback=fallback,
        catalog=catalog,
        timeout_seconds=setting("SENTINEL_LLM_TIMEOUT",
                                "timeout_seconds", 30.0, 1, 300),
        health_timeout_seconds=setting(
            "SENTINEL_LLM_HEALTH_TIMEOUT", "health_timeout_seconds",
            10.0, 1, 60),
        max_retries=setting("SENTINEL_LLM_MAX_RETRIES", "max_retries",
                            2, 0, 5, integer=True),
        retry_base_delay_seconds=setting(
            "SENTINEL_LLM_RETRY_BASE_DELAY",
            "retry_base_delay_seconds", 0.5, 0, 30),
        max_output_tokens=setting("SENTINEL_LLM_MAX_OUTPUT_TOKENS",
                                  "max_output_tokens", 1024, 1, 32768,
                                  integer=True),
        budgets=budgets,
        pricing_overrides=pricing_overrides,
        enabled=bool(enabled),
        source_path=source_path,
        _secrets=tuple(dict.fromkeys(secrets)),
    )


def _validate_pricing(overrides):
    def check_entry(entry, where):
        if not isinstance(entry, dict):
            raise LLMConfigError(f"pricing entry {where} must be an object")
        for key in ("input_per_1m", "output_per_1m"):
            if key not in entry:
                raise LLMConfigError(
                    f"pricing entry {where} needs input_per_1m and "
                    "output_per_1m")
            _number(entry[key], f"pricing {where}.{key}",
                    minimum=0, maximum=10**6)

    for key, value in overrides.items():
        if isinstance(value, dict) and "input_per_1m" in value:
            check_entry(value, key)  # flat model form
        elif isinstance(value, dict):
            if normalize_provider(key) is None:
                raise LLMConfigError(
                    f"unknown provider in pricing overrides: {key}")
            for model, entry in value.items():
                check_entry(entry, f"{key}/{model}")
        else:
            raise LLMConfigError(f"pricing entry {key} must be an object")
