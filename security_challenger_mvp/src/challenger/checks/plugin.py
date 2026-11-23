import importlib.util
import json
from pathlib import Path
from typing import Any

from challenger.checks.base import Check, CheckContext, CheckResult
from challenger.config import PluginsConfig


class PluginError(Exception):
    """Raised when a plugin cannot be found, loaded, or validated."""
    pass


def _validate_check_instance(instance: Any, plugin_name: str) -> Check:
    """Validate that an object conforms to the Check protocol."""
    if not hasattr(instance, "name") or not isinstance(instance.name, str):
        raise PluginError(f"Plugin '{plugin_name}' missing string attribute 'name'")
    if not hasattr(instance, "required") or not isinstance(instance.required, bool):
        raise PluginError(f"Plugin '{plugin_name}' missing boolean attribute 'required'")
    if not hasattr(instance, "run") or not callable(instance.run):
        raise PluginError(f"Plugin '{plugin_name}' missing callable method 'run(ctx: CheckContext)'")
    return instance


def load_plugin_from_file(
    plugin_file: Path,
    plugin_name: str,
    base_dir: Path,
) -> Check:
    """Safely import a Check plugin from a local Python file with path traversal enforcement."""
    resolved_file = plugin_file.resolve()
    resolved_dir = base_dir.resolve()

    if resolved_file == resolved_dir or resolved_dir not in resolved_file.parents:
        raise PluginError(
            f"Directory traversal rejected: plugin file '{resolved_file}' must reside within plugins directory '{resolved_dir}'"
        )

    if not resolved_file.is_file():
        raise PluginError(f"Plugin file '{resolved_file}' does not exist")

    module_name = f"challenger_plugin_{plugin_name}"
    spec = importlib.util.spec_from_file_location(module_name, str(resolved_file))
    if spec is None or spec.loader is None:
        raise PluginError(f"Failed to create module spec for plugin file '{resolved_file}'")

    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)
    except Exception as exc:
        raise PluginError(f"Error executing plugin module '{plugin_name}': {exc}") from exc

    # Look for plugin check class or factory in the module
    check_instance: Any = None
    if hasattr(module, "get_check") and callable(module.get_check):
        check_instance = module.get_check()
    elif hasattr(module, "create_check") and callable(module.create_check):
        check_instance = module.create_check()
    elif hasattr(module, "PluginCheck") and isinstance(module.PluginCheck, type):
        check_instance = module.PluginCheck()
    else:
        # Search for any class in the module implementing Check
        for attr_name in dir(module):
            attr_val = getattr(module, attr_name)
            if isinstance(attr_val, type) and attr_name.endswith("Check") and attr_name != "Check":
                try:
                    check_instance = attr_val()
                    break
                except Exception:
                    pass

    if check_instance is None:
        raise PluginError(
            f"Plugin module '{plugin_name}' does not define a Check class or get_check() factory"
        )

    return _validate_check_instance(check_instance, plugin_name)


def load_plugin_from_manifest(
    manifest_file: Path,
    plugin_name: str,
    base_dir: Path,
) -> Check:
    """Load a Check plugin defined via manifest.json with entry point specification."""
    resolved_manifest = manifest_file.resolve()
    resolved_dir = base_dir.resolve()

    if resolved_manifest == resolved_dir or resolved_dir not in resolved_manifest.parents:
        raise PluginError("Directory traversal rejected in plugin manifest path")

    try:
        with open(resolved_manifest, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception as exc:
        raise PluginError(f"Failed to parse plugin manifest '{resolved_manifest}': {exc}") from exc

    entry_point = data.get("entry_point")
    if not entry_point or ":" not in entry_point:
        raise PluginError(
            f"Invalid entry_point in manifest '{resolved_manifest}', expected 'file.py:ClassName'"
        )

    file_part, class_part = entry_point.split(":", 1)
    target_py = (manifest_file.parent / file_part.strip()).resolve()

    if target_py == resolved_dir or resolved_dir not in target_py.parents:
        raise PluginError("Directory traversal rejected: manifest entry point must reside in plugin directory")

    module_name = f"challenger_manifest_plugin_{plugin_name}"
    spec = importlib.util.spec_from_file_location(module_name, str(target_py))
    if spec is None or spec.loader is None:
        raise PluginError(f"Failed to load entry point module '{target_py}'")

    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)
    except Exception as exc:
        raise PluginError(f"Error executing plugin module from manifest: {exc}") from exc

    cls_obj = getattr(module, class_part.strip(), None)
    if cls_obj is None or not isinstance(cls_obj, type):
        raise PluginError(f"Entry point class '{class_part}' not found in '{target_py}'")

    instance = cls_obj()
    return _validate_check_instance(instance, plugin_name)


def load_plugins(plugins_config: PluginsConfig) -> list[Check]:
    """Load all explicitly enabled plugins from the configured local directory."""
    if not plugins_config.enabled_plugins:
        return []

    plugins_dir = plugins_config.directory.resolve()
    if not plugins_dir.is_dir():
        raise PluginError(f"Configured plugins directory does not exist: '{plugins_dir}'")

    loaded_checks: list[Check] = []

    for name in plugins_config.enabled_plugins:
        # Check for directory traversal in plugin name
        if "/" in name or "\\" in name or ".." in name:
            raise PluginError(f"Invalid plugin name containing path separators: '{name}'")

        # 1. Check for single file: <plugins_dir>/<name>.py
        single_file = plugins_dir / f"{name}.py"
        if single_file.is_file():
            chk = load_plugin_from_file(single_file, name, plugins_dir)
            loaded_checks.append(chk)
            continue

        # 2. Check for plugin package: <plugins_dir>/<name>/
        pkg_dir = plugins_dir / name
        if pkg_dir.is_dir():
            manifest_path = pkg_dir / "manifest.json"
            if manifest_path.is_file():
                chk = load_plugin_from_manifest(manifest_path, name, plugins_dir)
                loaded_checks.append(chk)
                continue
            init_file = pkg_dir / "__init__.py"
            if init_file.is_file():
                chk = load_plugin_from_file(init_file, name, plugins_dir)
                loaded_checks.append(chk)
                continue

        raise PluginError(f"Enabled plugin '{name}' not found in '{plugins_dir}'")

    return loaded_checks
