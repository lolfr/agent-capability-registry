"""Honest health: /tmp/health is touched ONLY while connected; retained status + LWT."""
from __future__ import annotations

import json
import logging
import os
import time

from .registry import iso

log = logging.getLogger("kanaloa.health")
HEALTH_FILE = os.environ.get("HEALTH_FILE", "/tmp/health")


def touch_if(ok: bool) -> None:
    if not ok:
        return
    try:
        with open(HEALTH_FILE, "a"):
            os.utime(HEALTH_FILE, None)
    except OSError as e:
        log.warning("health: %s", e)


def status_payload(status: str, version: str, interval: int, counters: dict | None = None) -> str:
    body = {"status": status, "ts": iso(time.time()), "version": version, "service": "kanaloa", "interval": interval}
    if counters:
        body["counters"] = counters
    return json.dumps(body, ensure_ascii=False)
