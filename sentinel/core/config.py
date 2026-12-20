"""Scope/engagement config loading from JSON.

File format:
    {"engagement": "Acme Q3", "domains": ["*.example.com"],
     "ips": ["203.0.113.10"], "cidrs": ["198.51.100.0/24"],
     "allow_localhost": false,
     "urls": ["https://example.com/app"],
     "api_endpoints": ["https://api.example.com/v1"],
     "cloud_accounts": ["123456789012"],
     "cloud_projects": ["acme-prod"],
     "organizations": ["Acme Inc"],
     "usernames": ["acme_official"],
     "emails": ["security@example.com"],
     "repositories": ["ghcr.io/acme/"],
     "interfaces": ["wlan0mon"],
     "local_artifacts": ["/srv/acme-evidence"],
     "rate_limits": {"per_target_per_minute": 60, "cooldown_seconds": 30}}

Legacy files with only domains/ips/cidrs keep working; subject fields
default to empty (those subject types are then denied, fail closed).
"""
from __future__ import annotations

import json

from sentinel.core.scope import SUBJECT_LIST_FIELDS, Scope

_LIST_KEYS = ("domains", "ips", "cidrs") + SUBJECT_LIST_FIELDS


def load_config(path) -> dict:
    """Read and validate a scope JSON file; returns the raw config dict
    (including any extra engagement metadata keys)."""
    with open(path, "r", encoding="utf-8") as fh:
        try:
            data = json.load(fh)
        except json.JSONDecodeError as exc:
            raise ValueError(f"invalid JSON in scope file {path}: {exc}") from None
    if not isinstance(data, dict):
        raise ValueError(f"scope file {path} must contain a JSON object")
    for key in _LIST_KEYS:
        value = data.get(key, [])
        if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            raise ValueError(f"scope file {path}: {key!r} must be a list of strings")
    if "allow_localhost" in data and not isinstance(data["allow_localhost"], bool):
        raise ValueError(f"scope file {path}: 'allow_localhost' must be true or false")
    if "engagement" in data and not isinstance(data["engagement"], str):
        raise ValueError(f"scope file {path}: 'engagement' must be a string")
    if "rate_limits" in data and data["rate_limits"] is not None:
        # Validate now so a typo fails at load, not mid-assessment.
        from sentinel.core.ratelimit import config_from_dict
        try:
            config_from_dict(data["rate_limits"])
        except ValueError as exc:
            raise ValueError(f"scope file {path}: {exc}") from None
    return data


def load_scope_file(path) -> Scope:
    """Load a Scope from a JSON scope file."""
    data = load_config(path)
    subjects = {field_name: data.get(field_name, [])
                for field_name in SUBJECT_LIST_FIELDS}
    return Scope(
        domains=data.get("domains", []),
        ips=data.get("ips", []),
        cidrs=data.get("cidrs", []),
        allow_localhost=data.get("allow_localhost", False),
        engagement=data.get("engagement", ""),
        rate_limits=data.get("rate_limits"),
        **subjects,
    )
