"""Configuration: everything comes from the environment (name-agnostic) plus one YAML parameter file."""
from __future__ import annotations

import logging
import os
import socket
import sys
from dataclasses import dataclass, field

import yaml

log = logging.getLogger("kanaloa.config")


def _env(key: str, default: str) -> str:
    return os.environ.get(key, default)


@dataclass
class Settings:
    service_name: str = field(default_factory=lambda: _env("SERVICE_NAME", "kanaloa"))
    # --- MQTT (control-plane transport) ---
    mqtt_host: str = field(default_factory=lambda: _env("MQTT_HOST", "localhost"))
    mqtt_port: int = field(default_factory=lambda: int(_env("MQTT_PORT", "1883")))
    mqtt_user: str = field(default_factory=lambda: _env("MQTT_USER", "kanaloa"))
    # Password read from a FILE (e.g. a Docker secret). Empty path = anonymous broker (demo only).
    mqtt_pass_file: str = field(default_factory=lambda: _env("MQTT_PASS_FILE", ""))
    topic_announce: str = field(default_factory=lambda: _env("TOPIC_ANNOUNCE", "lifeos/kanaloa/announce"))
    topic_registry: str = field(default_factory=lambda: _env("TOPIC_REGISTRY", "lifeos/kanaloa/registry"))
    topic_events: str = field(default_factory=lambda: _env("TOPIC_EVENTS", "lifeos/kanaloa/events"))
    topic_presence: str = field(default_factory=lambda: _env("TOPIC_PRESENCE", "lifeos/kanaloa/presence/+"))
    topic_sys_status: str = field(default_factory=lambda: _env("TOPIC_SYS_STATUS", "lifeos/sys/+/status"))
    # Older health convention still accepted as a liveness signal during migration.
    topic_health_legacy: str = field(default_factory=lambda: _env("TOPIC_HEALTH_LEGACY", "legacy/health/+"))
    sys_status_topic: str = field(default_factory=lambda: _env("SYS_STATUS_TOPIC", "lifeos/sys/kanaloa/status"))
    # --- declared manifests (filled by bin/collect-manifests.sh) ---
    declared_dir: str = field(default_factory=lambda: _env("DECLARED_DIR", "/declared"))
    scan_interval_s: int = field(default_factory=lambda: int(_env("SCAN_INTERVAL_S", "300")))
    registry_republish_s: int = field(default_factory=lambda: int(_env("REGISTRY_REPUBLISH_S", "900")))
    # --- optional persistence (MySQL/MariaDB); empty DB_HOST = in-memory only ---
    db_host: str = field(default_factory=lambda: _env("DB_HOST", ""))
    db_port: int = field(default_factory=lambda: int(_env("DB_PORT", "3306")))
    db_user: str = field(default_factory=lambda: _env("DB_USER", "kanaloa"))
    db_name: str = field(default_factory=lambda: _env("DB_NAME", "kanaloa"))
    db_pass_file: str = field(default_factory=lambda: _env("DB_PASS_FILE", "/run/secrets/DB_PASSWORD"))
    # --- optional sink for conflict events (HTTP POST of a JSON "atom"); empty = disabled ---
    ingest_url: str = field(default_factory=lambda: _env("INGEST_URL", ""))
    config_path: str = field(default_factory=lambda: _env("CONFIG_PATH", "/config/kanaloa.yml"))
    data_dir: str = field(default_factory=lambda: _env("DATA_DIR", "/data"))
    log_level: str = field(default_factory=lambda: _env("LOG_LEVEL", "INFO"))
    heartbeat_s: int = field(default_factory=lambda: int(_env("HEARTBEAT_S", "300")))
    tick_s: float = field(default_factory=lambda: float(_env("TICK_S", "5")))
    host_label: str = field(default_factory=lambda: _env("HOST_LABEL", socket.gethostname()))


def read_secret(path: str) -> str:
    """Mandatory secret: missing/empty = ERROR + exit 2 (fail closed at start-up)."""
    try:
        with open(path, "r", encoding="utf-8") as fh:
            value = fh.read().strip()
    except OSError as e:
        log.error("secret unreadable %s: %s", path, e)
        sys.exit(2)
    if not value:
        log.error("empty secret: %s", path)
        sys.exit(2)
    return value


def read_secret_optional(path: str) -> str | None:
    """Degradable secret: missing/empty = None + WARNING."""
    try:
        with open(path, "r", encoding="utf-8") as fh:
            value = fh.read().strip()
    except OSError:
        log.warning("optional secret missing: %s", path)
        return None
    return value or None


DEFAULT_CONFIG: dict = {
    "expire_declared_days": 14,
    "expire_absent_days": 30,
    "lifecycle_check_s": 600,
    "conflicts": {"emit_atoms": True, "exclude_atoms": ["orphan_producer"]},
    "shared_types": {},
    "bootstrap_from_retained": True,
}


def validate_config(cfg: dict) -> dict:
    if not isinstance(cfg, dict):
        raise ValueError("kanaloa.yml: not a mapping")
    merged = dict(DEFAULT_CONFIG)
    merged.update(cfg)
    for k in ("expire_declared_days", "expire_absent_days", "lifecycle_check_s"):
        if int(merged[k]) <= 0:
            raise ValueError(f"kanaloa.yml: {k} must be > 0")
    c = merged.get("conflicts") or {}
    merged["conflicts"] = {"emit_atoms": bool(c.get("emit_atoms", True)),
                           "exclude_atoms": list(c.get("exclude_atoms") or ["orphan_producer"])}
    st = merged.get("shared_types") or {}
    if not isinstance(st, dict):
        raise ValueError("kanaloa.yml: shared_types must be a mapping {type: reason}")
    for t, reason in st.items():
        if not str(reason or "").strip():
            raise ValueError(f"kanaloa.yml: shared_types.{t} — a reason is mandatory")
    merged["shared_types"] = {str(t).strip().lower(): str(r).strip() for t, r in st.items()}
    return merged


def load_config(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as fh:
        return validate_config(yaml.safe_load(fh) or {})
