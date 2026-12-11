"""Degradable persistence. The store is a REBUILD source at start-up, never a read path for services.

Two implementations behind the same three methods (`load`, `upsert`, `enabled`):
  - NullStore  : in-memory only (default). On restart the registry bootstraps from the
                 retained MQTT snapshot instead.
  - MySQLStore : table `kanaloa_registry` (schema/kanaloa_registry.sql), via PyMySQL.
Any database error is logged once and the service keeps running in memory.
"""
from __future__ import annotations

import json
import logging
from datetime import datetime, timezone

log = logging.getLogger("kanaloa.store")


def _dt(ts):
    return None if ts is None else datetime.fromtimestamp(ts, tz=timezone.utc).replace(tzinfo=None)


def _ts(dt):
    return None if dt is None else dt.replace(tzinfo=timezone.utc).timestamp()


class NullStore:
    enabled = False

    def load(self) -> list[dict]:
        return []

    def upsert(self, row: dict) -> bool:
        return False


class MySQLStore:
    def __init__(self, host: str, port: int, user: str, password: str | None, database: str):
        self.params = dict(host=host, port=port, user=user, password=password or "", database=database,
                           charset="utf8mb4", autocommit=True, connect_timeout=5)
        self.enabled = bool(host and password)
        self._warned = False

    def _conn(self):
        import pymysql
        return pymysql.connect(cursorclass=pymysql.cursors.DictCursor, **self.params)

    def load(self) -> list[dict]:
        if not self.enabled:
            return []
        try:
            with self._conn() as c, c.cursor() as cur:
                cur.execute("SELECT service_id, sys_id, manifest, manifest_hash, status, first_seen, last_seen, "
                            "declared_path, host, last_online_at, last_offline_at FROM kanaloa_registry")
                rows = []
                for r in cur.fetchall():
                    r["manifest"] = json.loads(r["manifest"]) if isinstance(r["manifest"], str) else r["manifest"]
                    for k in ("first_seen", "last_seen", "last_online_at", "last_offline_at"):
                        r[k] = _ts(r[k])
                    rows.append(r)
                log.info("registry reloaded from the database: %d services", len(rows))
                return rows
        except Exception as e:
            self._warn("load", e)
            return []

    def upsert(self, row: dict) -> bool:
        if not self.enabled:
            return False
        try:
            with self._conn() as c, c.cursor() as cur:
                cur.execute(
                    "INSERT INTO kanaloa_registry (service_id, sys_id, role, domain, manifest, manifest_hash, status, "
                    "first_seen, last_seen, declared_path, host, last_online_at, last_offline_at) "
                    "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) "
                    "ON DUPLICATE KEY UPDATE sys_id=VALUES(sys_id), role=VALUES(role), domain=VALUES(domain), "
                    "manifest=VALUES(manifest), manifest_hash=VALUES(manifest_hash), status=VALUES(status), "
                    "last_seen=VALUES(last_seen), declared_path=VALUES(declared_path), host=VALUES(host), "
                    "last_online_at=VALUES(last_online_at), last_offline_at=VALUES(last_offline_at)",
                    (row["service_id"], row["sys_id"], row["role"], row["domain"],
                     json.dumps(row["manifest"], ensure_ascii=False), row["manifest_hash"], row["status"],
                     _dt(row["first_seen"]), _dt(row["last_seen"]), row.get("declared_path"), row.get("host"),
                     _dt(row.get("last_online_at")), _dt(row.get("last_offline_at"))))
            return True
        except Exception as e:
            self._warn("upsert", e)
            return False

    def _warn(self, what: str, e: Exception) -> None:
        if not self._warned:
            log.warning("database unavailable (%s: %s) — continuing in memory", what, e)
            self._warned = True


def make_store(host: str, port: int, user: str, password: str | None, database: str):
    return MySQLStore(host, port, user, password, database) if host else NullStore()
