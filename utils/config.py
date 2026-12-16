"""
Configuration loader for StegXtract.

Settings come from three layers, later ones winning:

1. Built-in defaults (:data:`DEFAULTS`).
2. ``config/settings.yaml`` next to the project.
3. A user file passed with ``--config`` or the ``STEGXTRACT_CONFIG``
   environment variable.

PyYAML is optional. Without it the built-in defaults are used and a
warning is logged once.
"""

import copy
import logging
import os
from typing import Any, Dict, Optional

logger = logging.getLogger("stegxtract.config")

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_CONFIG_PATH = os.path.join(PROJECT_ROOT, "config", "settings.yaml")

DEFAULTS: Dict[str, Any] = {
    "scan": {
        "default_mode": "normal",
        "default_format": "both",
        "max_file_size_mb": 100,
        "timeout_per_tool": 30,
        "flag_prefixes": [],
    },
    "output": {
        "default_dir": "output",
        "save_visual": True,
        "extract_archives": True,
        "max_archive_extract_mb": 50,
    },
    "tools": {
        "use_external": True,
        "tool_paths": {},
    },
    "passwords": {
        "use_smart_passwords": True,
        "use_builtin_wordlist": True,
        "max_wordlist_attempts": 500,
        "four_digit_bruteforce": False,
    },
    "report": {
        "include_recommendations": True,
        "max_report_preview_chars": 5000,
    },
    "nuclear": {
        "xor_bruteforce": True,
        "xor_multibyte": True,
    },
    "web": {
        "allow_nuclear": False,
    },
}

_config: Optional[Dict[str, Any]] = None
_loaded_from: list = []


def _deep_merge(base: Dict[str, Any], override: Dict[str, Any]) -> Dict[str, Any]:
    for key, value in (override or {}).items():
        if isinstance(value, dict) and isinstance(base.get(key), dict):
            _deep_merge(base[key], value)
        else:
            base[key] = value
    return base


def _read_yaml(path: str) -> Dict[str, Any]:
    try:
        import yaml  # type: ignore
    except ImportError:
        logger.warning("PyYAML not installed; ignoring %s (pip install pyyaml)", path)
        return {}
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
        if not isinstance(data, dict):
            logger.warning("Config %s is not a mapping; ignored", path)
            return {}
        return data
    except (OSError, yaml.YAMLError) as exc:
        logger.warning("Could not read config %s: %s", path, exc)
        return {}


def load_config(path: Optional[str] = None) -> Dict[str, Any]:
    """(Re)load configuration. *path* is an optional user config file."""
    global _config, _loaded_from
    cfg = copy.deepcopy(DEFAULTS)
    _loaded_from = []
    sources = [DEFAULT_CONFIG_PATH]
    env_path = os.environ.get("STEGXTRACT_CONFIG")
    if env_path:
        sources.append(env_path)
    if path:
        if not os.path.isfile(path):
            raise FileNotFoundError(f"Config file not found: {path}")
        sources.append(path)
    for src in sources:
        if src and os.path.isfile(src):
            _deep_merge(cfg, _read_yaml(src))
            _loaded_from.append(os.path.abspath(src))
    _config = cfg
    return cfg


def get_config() -> Dict[str, Any]:
    """Return the active configuration, loading defaults on first use."""
    if _config is None:
        load_config()
    return _config  # type: ignore[return-value]


def cfg(dotted: str, default: Any = None) -> Any:
    """Read one setting, e.g. ``cfg("scan.timeout_per_tool", 30)``."""
    node: Any = get_config()
    for part in dotted.split("."):
        if not isinstance(node, dict) or part not in node:
            return default
        node = node[part]
    return node


def loaded_sources() -> list:
    """Paths of config files that were applied, for display."""
    get_config()
    return list(_loaded_from)
