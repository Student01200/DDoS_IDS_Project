"""Reads config/*.yaml. Paths in code come from here or from command-line arguments, never from a machine path."""
import os
from pathlib import Path

import yaml

CONFIG_DIR = Path(os.environ.get("DDOS_CONFIG_DIR", "config"))


def load(name, default=None):
    """Load config/<name>.yaml. A missing file gives `default` (or {}), so tests and replays work without it."""
    p = CONFIG_DIR / f"{name}.yaml"
    if not p.is_file():
        return dict(default or {})
    with open(p, encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    if not isinstance(data, dict):
        raise ValueError(f"{p} must contain a mapping")
    return {**(default or {}), **data}
