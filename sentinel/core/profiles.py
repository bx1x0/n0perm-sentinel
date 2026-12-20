"""Execution config profiles: stealth / standard / aggressive.

A profile bundles the knobs that control how hard SENTINEL may push a
target: per-tool ``timeout`` (seconds), ``rate_per_minute`` (per target,
see :class:`sentinel.core.ratelimit.RateLimiter`) and ``concurrency``
(max parallel tool runs, see :mod:`sentinel.core.pool`).

Profiles are loadable from JSON with strict validation: unknown keys,
wrong types (including booleans where numbers belong) and out-of-range
values are rejected with ``ValueError`` rather than silently clamped,
so a typo in an engagement config cannot quietly become "aggressive".
"""
from __future__ import annotations

import json
from dataclasses import dataclass

__all__ = [
    "ConfigProfile", "PROFILES", "get_profile", "profile_from_dict",
    "load_profiles", "load_profiles_from_json", "load_profile",
]

# Hard ceilings: no JSON profile may exceed these, whatever it asks for.
MAX_TIMEOUT = 3600
MAX_RATE_PER_MINUTE = 10000
MAX_CONCURRENCY = 64

_FIELDS = {"name", "timeout", "rate_per_minute", "concurrency", "description"}


def _validate(name, timeout, rate_per_minute, concurrency):
    if not isinstance(name, str) or not name.strip():
        raise ValueError("profile name must be a non-empty string")
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) \
            or not (0 < timeout <= MAX_TIMEOUT):
        raise ValueError(
            f"profile {name!r}: timeout must be in (0, {MAX_TIMEOUT}] seconds")
    if isinstance(rate_per_minute, bool) \
            or not isinstance(rate_per_minute, (int, float)) \
            or not (0 < rate_per_minute <= MAX_RATE_PER_MINUTE):
        raise ValueError(
            f"profile {name!r}: rate_per_minute must be in "
            f"(0, {MAX_RATE_PER_MINUTE}]")
    if isinstance(concurrency, bool) or not isinstance(concurrency, int) \
            or not (1 <= concurrency <= MAX_CONCURRENCY):
        raise ValueError(
            f"profile {name!r}: concurrency must be an integer in "
            f"[1, {MAX_CONCURRENCY}]")


@dataclass(frozen=True)
class ConfigProfile:
    name: str
    timeout: float = 120
    rate_per_minute: float = 60
    concurrency: int = 4
    description: str = ""

    def __post_init__(self):
        _validate(self.name, self.timeout, self.rate_per_minute,
                  self.concurrency)
        if not isinstance(self.description, str):
            raise ValueError("profile description must be a string")

    # Aliases matching the other modules' vocabulary.
    @property
    def per_target_per_minute(self) -> float:
        return self.rate_per_minute

    @property
    def max_workers(self) -> int:
        return self.concurrency

    def rate_limiter(self):
        from sentinel.core.ratelimit import RateLimiter
        return RateLimiter(self.rate_per_minute)

    def to_dict(self) -> dict:
        return {"name": self.name, "timeout": self.timeout,
                "rate_per_minute": self.rate_per_minute,
                "concurrency": self.concurrency,
                "description": self.description}


PROFILES: dict[str, ConfigProfile] = {
    "stealth": ConfigProfile(
        name="stealth", timeout=180, rate_per_minute=6, concurrency=1,
        description="Slow and quiet: one tool at a time, 6 requests/min/target."),
    "standard": ConfigProfile(
        name="standard", timeout=120, rate_per_minute=60, concurrency=4,
        description="Default assessment pace."),
    "aggressive": ConfigProfile(
        name="aggressive", timeout=90, rate_per_minute=600, concurrency=16,
        description="Fast lab/CTF pace; only where the engagement allows it."),
}


def get_profile(name: str) -> ConfigProfile:
    """Return a built-in profile by name (case-insensitive)."""
    key = str(name).strip().lower()
    try:
        return PROFILES[key]
    except KeyError:
        raise ValueError(
            f"unknown profile: {name!r} "
            f"(available: {', '.join(sorted(PROFILES))})") from None


def profile_from_dict(data, name=None) -> ConfigProfile:
    """Build (and validate) a profile from a decoded JSON object."""
    if not isinstance(data, dict):
        raise ValueError("profile must be a JSON object")
    unknown = set(data) - _FIELDS
    if unknown:
        raise ValueError(f"unknown profile fields: {sorted(unknown)}")
    profile_name = data.get("name", name)
    if profile_name is None:
        raise ValueError("profile requires a name")
    if name is not None and "name" in data and data["name"] != name:
        raise ValueError(
            f"profile name mismatch: key {name!r} vs field {data['name']!r}")
    missing = [f for f in ("timeout", "rate_per_minute", "concurrency")
               if f not in data]
    if missing:
        raise ValueError(f"profile {profile_name!r} missing fields: {missing}")
    return ConfigProfile(
        name=profile_name,
        timeout=data["timeout"],
        rate_per_minute=data["rate_per_minute"],
        concurrency=data["concurrency"],
        description=data.get("description", ""),
    )


def load_profiles(data) -> dict:
    """Validate a decoded JSON mapping of name -> profile object.

    Also accepts a single profile object (with a ``name`` field), which
    yields a one-entry dict. Built-ins are not merged in implicitly.
    """
    if not isinstance(data, dict) or not data:
        raise ValueError("profiles JSON must be a non-empty object")
    if "timeout" in data or "rate_per_minute" in data or "concurrency" in data:
        profile = profile_from_dict(data)
        return {profile.name: profile}
    profiles = {}
    for name, spec in data.items():
        if not isinstance(name, str) or not name.strip():
            raise ValueError(f"invalid profile name: {name!r}")
        profiles[name] = profile_from_dict(spec, name=name)
    return profiles


def load_profiles_from_json(path) -> dict:
    """Load and validate profiles from a JSON file."""
    with open(path, "r", encoding="utf-8") as fh:
        try:
            data = json.load(fh)
        except json.JSONDecodeError as exc:
            raise ValueError(f"invalid JSON in profiles file {path}: {exc}") \
                from None
    return load_profiles(data)


def load_profile(name_or_path, path=None) -> ConfigProfile:
    """``load_profile("stealth")`` for a built-in, or
    ``load_profile("custom", path="profiles.json")`` from a JSON file."""
    if path is None:
        return get_profile(name_or_path)
    profiles = load_profiles_from_json(path)
    try:
        return profiles[name_or_path]
    except KeyError:
        raise ValueError(
            f"profile {name_or_path!r} not in {path} "
            f"(available: {', '.join(sorted(profiles))})") from None
