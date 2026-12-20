"""Plugin loading with manifest validation (fail closed, atomic).

Layout::

    plugins/
      my_plugin/
        manifest.json   {"name": "my_plugin", "version": "0.1.0",
                         "entrypoint": "plugin.py",
                         "adapters": ["MyAdapter"],
                         "permissions": {"network": false}}
        plugin.py       # defines MyAdapter(BuiltinAdapter|ExternalAdapter)

``load_plugins(directory, registry)`` also accepts ``directory`` being a
single plugin directory (``manifest.json`` directly inside it).

Trust boundary: loading a plugin *executes its Python code*. Manifest
validation is not a sandbox and cannot make untrusted code safe; only
load plugins from sources you trust, exactly as you would import a
package. What validation does guarantee is that a plugin cannot
*accidentally or quietly* widen its declared surface:

* entrypoint must resolve inside its own plugin directory (no ``..``,
  absolute paths, or symlink escapes);
* adapter classes must subclass ``BuiltinAdapter``/``ExternalAdapter``
  (not ``BaseAdapter`` directly, not arbitrary callables);
* tool names must be valid and not duplicate existing/queued tools;
* a network tool requires ``permissions.network: true`` *and* a
  ``target_param`` (otherwise it would bypass the registry scope gate);
* external binaries must be plain binary names (no paths, no flags).

Loading is atomic: every plugin is validated before any is registered,
so a bad manifest leaves the registry untouched.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import re
import sys
from pathlib import Path

from sentinel.adapters.base import BuiltinAdapter, ExternalAdapter
from sentinel.core.models import ParamSpec, ToolSpec

__all__ = ["PluginError", "load_plugins", "validate_manifest"]

_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_TOOL_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_VERSION_RE = re.compile(r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")
_CLASS_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_MANIFEST_FIELDS = {"name", "version", "entrypoint", "adapters", "permissions"}
_PERMISSION_FIELDS = {"network"}


class PluginError(ValueError):
    """A plugin manifest/module failed validation; nothing was loaded."""


def validate_manifest(manifest, plugin_dir=None) -> dict:
    """Validate a decoded manifest dict; returns it unchanged if valid."""
    where = f"plugin in {plugin_dir}" if plugin_dir else "plugin"
    if not isinstance(manifest, dict):
        raise PluginError(f"{where}: manifest must be a JSON object")
    missing = _MANIFEST_FIELDS - set(manifest)
    if missing:
        raise PluginError(f"{where}: manifest missing fields: {sorted(missing)}")
    unknown = set(manifest) - _MANIFEST_FIELDS
    if unknown:
        raise PluginError(f"{where}: unknown manifest fields: {sorted(unknown)}")

    name = manifest["name"]
    if not isinstance(name, str) or not _NAME_RE.match(name):
        raise PluginError(f"{where}: invalid plugin name: {name!r}")
    version = manifest["version"]
    if not isinstance(version, str) or not _VERSION_RE.match(version):
        raise PluginError(f"plugin {name}: invalid version: {version!r}")
    entrypoint = manifest["entrypoint"]
    if not isinstance(entrypoint, str) or not entrypoint.endswith(".py") \
            or not entrypoint.strip():
        raise PluginError(
            f"plugin {name}: entrypoint must be a .py file name")
    adapters = manifest["adapters"]
    if not isinstance(adapters, list) or not adapters \
            or not all(isinstance(a, str) and _CLASS_RE.match(a)
                       for a in adapters):
        raise PluginError(
            f"plugin {name}: adapters must be a non-empty list of "
            f"class names")
    if len(set(adapters)) != len(adapters):
        raise PluginError(f"plugin {name}: duplicate adapter class names")
    permissions = manifest["permissions"]
    if not isinstance(permissions, dict):
        raise PluginError(f"plugin {name}: permissions must be an object")
    unknown_perms = set(permissions) - _PERMISSION_FIELDS
    if unknown_perms:
        raise PluginError(
            f"plugin {name}: unknown permissions: {sorted(unknown_perms)}")
    if "network" not in permissions \
            or not isinstance(permissions["network"], bool):
        raise PluginError(
            f"plugin {name}: permissions.network must be true or false")
    return manifest


def _resolve_entrypoint(plugin_dir: Path, entrypoint: str,
                        plugin_name: str) -> Path:
    candidate = Path(entrypoint)
    if candidate.is_absolute():
        raise PluginError(
            f"plugin {plugin_name}: entrypoint must be relative: "
            f"{entrypoint!r}")
    base = plugin_dir.resolve()
    resolved = (base / candidate).resolve()
    # Path traversal / symlink escape: resolved file must stay inside.
    if resolved != base and base not in resolved.parents:
        raise PluginError(
            f"plugin {plugin_name}: entrypoint escapes plugin directory: "
            f"{entrypoint!r}")
    if not resolved.is_file():
        raise PluginError(
            f"plugin {plugin_name}: entrypoint not found: {entrypoint!r}")
    return resolved


def _load_module(plugin_name: str, entrypoint_path: Path):
    digest = hashlib.sha256(
        str(entrypoint_path).encode()).hexdigest()[:12]
    module_name = f"sentinel_plugin_{plugin_name}_{digest}"
    spec = importlib.util.spec_from_file_location(module_name,
                                                  entrypoint_path)
    if spec is None or spec.loader is None:
        raise PluginError(f"plugin {plugin_name}: cannot load entrypoint")
    module = importlib.util.module_from_spec(spec)
    # Register before exec so dataclasses/pickling inside the plugin work;
    # remove again if execution fails so no half-loaded module lingers.
    sys.modules[module_name] = module
    try:
        spec.loader.exec_module(module)
    except Exception as exc:
        sys.modules.pop(module_name, None)
        raise PluginError(
            f"plugin {plugin_name}: entrypoint failed to load: "
            f"{type(exc).__name__}: {exc}") from None
    return module


def _validate_adapter(plugin_name, cls, network_permission):
    """Instantiate and validate one adapter class; returns the instance."""
    if not isinstance(cls, type):
        raise PluginError(
            f"plugin {plugin_name}: {cls!r} is not a class")
    if cls in (BuiltinAdapter, ExternalAdapter) or not issubclass(
            cls, (BuiltinAdapter, ExternalAdapter)):
        raise PluginError(
            f"plugin {plugin_name}: {cls.__name__} must subclass "
            f"BuiltinAdapter or ExternalAdapter")
    try:
        adapter = cls()
    except Exception as exc:
        raise PluginError(
            f"plugin {plugin_name}: {cls.__name__} must be constructible "
            f"with no arguments ({type(exc).__name__}: {exc})") from None
    spec = getattr(adapter, "spec", None)
    if not isinstance(spec, ToolSpec):
        raise PluginError(
            f"plugin {plugin_name}: {cls.__name__}.spec must be a ToolSpec")
    if not isinstance(spec.name, str) or not _TOOL_RE.match(spec.name):
        raise PluginError(
            f"plugin {plugin_name}: invalid tool name: {spec.name!r}")
    expected_kind = "builtin" if issubclass(cls, BuiltinAdapter) else "external"
    if spec.kind != expected_kind:
        raise PluginError(
            f"plugin {plugin_name}: tool {spec.name} kind {spec.kind!r} "
            f"does not match adapter class (expected {expected_kind!r})")
    if not isinstance(spec.network, bool):
        raise PluginError(
            f"plugin {plugin_name}: tool {spec.name} spec.network "
            f"must be a bool")
    if spec.network and not network_permission:
        raise PluginError(
            f"plugin {plugin_name}: tool {spec.name} declares network "
            f"access but manifest permissions.network is false")
    if spec.network and not spec.target_param:
        raise PluginError(
            f"plugin {plugin_name}: network tool {spec.name} must declare "
            f"target_param so the scope gate can enforce it")
    params = spec.params or []
    if not all(isinstance(p, ParamSpec) for p in params):
        raise PluginError(
            f"plugin {plugin_name}: tool {spec.name} params must be "
            f"ParamSpec instances")
    if expected_kind == "external":
        binary = spec.binary
        if not isinstance(binary, str) or not binary \
                or "/" in binary or "\\" in binary \
                or binary.startswith("-") or binary in (".", "..") \
                or any(c.isspace() for c in binary):
            raise PluginError(
                f"plugin {plugin_name}: tool {spec.name} binary must be "
                f"a plain binary name, got {binary!r}")
    return adapter


def _discover_plugin_dirs(directory: Path) -> list[Path]:
    if not directory.is_dir():
        raise PluginError(f"plugin directory not found: {directory}")
    if (directory / "manifest.json").is_file():
        return [directory]
    dirs = [child for child in sorted(directory.iterdir())
            if child.is_dir() and (child / "manifest.json").is_file()]
    return dirs


def load_plugins(directory, registry) -> list:
    """Load every plugin under ``directory`` into ``registry``.

    Returns the loaded plugin names (sorted by directory). Raises
    :class:`PluginError` -- registering nothing -- if any plugin is
    invalid, duplicates a tool name, or duplicates another plugin name.
    """
    if registry is None or not callable(getattr(registry, "register", None)):
        raise PluginError("registry must provide register()")
    root = Path(directory)
    plugin_dirs = _discover_plugin_dirs(root)

    existing_tools = set()
    names_fn = getattr(registry, "names", None)
    if callable(names_fn):
        existing_tools = set(names_fn())

    staged = []  # (plugin_name, [adapter instances])
    seen_plugins: set[str] = set()
    seen_tools: set[str] = set(existing_tools)

    for plugin_dir in plugin_dirs:
        manifest_path = plugin_dir / "manifest.json"
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError) as exc:
            raise PluginError(
                f"plugin in {plugin_dir}: cannot read manifest: {exc}"
            ) from None
        except json.JSONDecodeError as exc:
            raise PluginError(
                f"plugin in {plugin_dir}: invalid manifest JSON: {exc}"
            ) from None
        validate_manifest(manifest, plugin_dir)
        plugin_name = manifest["name"]
        if plugin_name in seen_plugins:
            raise PluginError(f"duplicate plugin name: {plugin_name}")
        seen_plugins.add(plugin_name)

        entrypoint_path = _resolve_entrypoint(
            plugin_dir, manifest["entrypoint"], plugin_name)
        module = _load_module(plugin_name, entrypoint_path)

        adapters = []
        for class_name in manifest["adapters"]:
            cls = getattr(module, class_name, None)
            if cls is None:
                raise PluginError(
                    f"plugin {plugin_name}: adapter class not found in "
                    f"entrypoint: {class_name}")
            adapter = _validate_adapter(
                plugin_name, cls, manifest["permissions"]["network"])
            tool_name = adapter.spec.name
            if tool_name in seen_tools:
                raise PluginError(
                    f"plugin {plugin_name}: duplicate tool name: "
                    f"{tool_name}")
            seen_tools.add(tool_name)
            adapters.append(adapter)
        staged.append((plugin_name, adapters))

    # All validation passed: register atomically.
    loaded = []
    for plugin_name, adapters in staged:
        for adapter in adapters:
            registry.register(adapter)
        loaded.append(plugin_name)
    return loaded
