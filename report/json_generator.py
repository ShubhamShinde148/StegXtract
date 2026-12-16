"""
JSON report generator for StegXtract.

Writes the full scan results as JSON for scripting and CI use. numpy
values, bytes, paths and sets are converted to plain JSON types.
"""

import datetime
import json
import os
from pathlib import Path
from typing import Any, Dict

from utils.version import __version__


def _to_jsonable(obj: Any) -> Any:
    try:
        import numpy as np
        if isinstance(obj, np.generic):
            return obj.item()
        if isinstance(obj, np.ndarray):
            return obj.tolist()
    except ImportError:
        pass
    if isinstance(obj, (bytes, bytearray)):
        return obj.hex()
    if isinstance(obj, (set, frozenset)):
        return sorted(obj, key=str)
    if isinstance(obj, Path):
        return str(obj)
    if isinstance(obj, (datetime.date, datetime.datetime)):
        return obj.isoformat()
    return str(obj)


def _sanitize(obj: Any, depth: int = 0) -> Any:
    """Recursively make dict keys strings (json.dump rejects tuple keys)."""
    if depth > 50:
        return str(obj)
    if isinstance(obj, dict):
        return {str(k): _sanitize(v, depth + 1) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_sanitize(v, depth + 1) for v in obj]
    return obj


class JSONReportGenerator:
    """Serialises scan results to ``report_<name>.json``."""

    def __init__(self, scan_results: Dict[str, Any], image_path: str, output_dir: str = "output"):
        self.results = scan_results
        self.image_path = os.path.abspath(image_path)
        self.filename = os.path.basename(image_path)
        self.output_dir = output_dir

    def generate(self) -> str:
        path = os.path.join(self.output_dir, f"report_{os.path.splitext(self.filename)[0]}.json")
        payload = {
            "tool": "StegXtract",
            "version": __version__,
            "generated": datetime.datetime.now().isoformat(timespec="seconds"),
            "target": self.image_path,
            "results": _sanitize(self.results),
        }
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2, ensure_ascii=False, default=_to_jsonable)
        return path
