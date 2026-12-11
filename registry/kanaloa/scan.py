"""Declared manifests: DECLARED_DIR/*.yml copied by a HOST collector + index.json (file -> origin path)."""
from __future__ import annotations

import glob
import json
import logging
import os

import yaml

log = logging.getLogger("kanaloa.scan")


def read_declared(directory: str) -> list[tuple[dict, str]]:
    out: list[tuple[dict, str]] = []
    if not os.path.isdir(directory):
        return out
    index: dict = {}
    try:
        with open(os.path.join(directory, "index.json"), "r", encoding="utf-8") as fh:
            index = json.load(fh) or {}
    except (OSError, ValueError):
        pass
    for path in sorted(glob.glob(os.path.join(directory, "*.yml")) + glob.glob(os.path.join(directory, "*.yaml"))):
        name = os.path.basename(path)
        try:
            with open(path, "r", encoding="utf-8") as fh:
                m = yaml.safe_load(fh) or {}
        except (OSError, yaml.YAMLError) as e:
            log.warning("unreadable manifest %s: %s", path, e)
            continue
        if isinstance(m, dict):
            out.append((m, index.get(name) or path))
    return out
