"""Entry point: bus, registry, declared-manifest scan, persistence, retained snapshot, deltas, health."""
from __future__ import annotations

import json
import logging
import os
import signal
import socket
import sys
import threading
import time
import urllib.request
import uuid
from datetime import datetime, timezone

import yaml

from . import __version__
from .config import Settings, load_config, read_secret, read_secret_optional
from .health import status_payload, touch_if
from .journal import Journal
from .mqtt_io import Bus, matches
from .registry import Registry
from .scan import read_declared
from .store import make_store

log = logging.getLogger("kanaloa")


class App:
    def __init__(self, settings: Settings):
        self.s = settings
        self.cfg = load_config(settings.config_path)
        self.journal = Journal(settings.data_dir)
        self.reg = Registry()
        self.reg.shared_types = dict(self.cfg.get("shared_types") or {})
        self.lock = threading.Lock()
        self.stop = threading.Event()
        self.instance = f"{socket.gethostname()}-{uuid.uuid4().hex[:6]}"
        db_pass = read_secret_optional(settings.db_pass_file) if settings.db_host else None
        self.store = make_store(settings.db_host, settings.db_port, settings.db_user, db_pass, settings.db_name)
        mqtt_pass = read_secret(settings.mqtt_pass_file) if settings.mqtt_pass_file else None
        self._dirty = False
        self._last_publish = 0.0
        self._bootstrapped = False
        self._bootstrap_deadline = 0.0
        self._status_sent = False
        self._ingest_err_logged = False
        subs = [settings.topic_announce, settings.topic_presence, settings.topic_sys_status,
                settings.topic_health_legacy]
        if self.cfg.get("bootstrap_from_retained", True):
            subs.append(settings.topic_registry)
        self.bus = Bus(settings.mqtt_host, settings.mqtt_port, settings.mqtt_user, mqtt_pass,
                       client_id=settings.service_name, subscriptions=subs, on_message=self.on_message,
                       will=(settings.sys_status_topic, '{"status":"offline","service":"kanaloa"}'),
                       on_connected=self._on_connected)

    # ---- start-up -----------------------------------------------------------------
    def _load_store(self) -> None:
        rows = self.store.load()
        if rows:
            with self.lock:
                n = self.reg.load_rows(rows)
            log.info("registry: %d services reloaded from the database", n)
            self._bootstrapped = True

    def _on_connected(self) -> None:
        self.send_status("online")
        self.announce_self()
        # our own status does not necessarily come back to us (filtering/ordering): mark ourselves online
        self._on_presence(self.s.service_name, True, "self")

    def announce_self(self) -> None:
        """Kanaloa announces itself like any other service — otherwise it would stay 'declared'."""
        path = os.environ.get("MANIFEST_PATH", "/kanaloa.yml")
        try:
            with open(path, "r", encoding="utf-8") as fh:
                man = yaml.safe_load(fh) or {}
            man.update({"announced_at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
                        "host": self.s.host_label, "instance": socket.gethostname()})
            self.bus.publish(self.s.topic_announce, json.dumps(man, ensure_ascii=False), retain=False)
        except Exception as e:
            log.warning("self-announce impossible: %s", e)
        if not self._bootstrapped and self.cfg.get("bootstrap_from_retained", True):
            self._bootstrap_deadline = time.time() + 5
        self._dirty = True   # republish the snapshot after every (re)connection

    # ---- MQTT dispatch ----------------------------------------------------------------
    def on_message(self, topic: str, payload: bytes, retained: bool) -> None:
        s = self.s
        if topic == s.topic_registry:
            self._on_registry_retained(payload)
            return
        if topic == s.topic_announce:
            self._on_announce(payload)
        elif matches(s.topic_sys_status, topic):
            sys_id = topic.split("/")[-2]
            if sys_id == s.service_name:
                return
            self._on_presence(sys_id, self._online_from_status(payload, ("online", "ok", "degraded")), "sys")
        elif matches(s.topic_presence, topic):
            self._on_presence(topic.rsplit("/", 1)[-1], self._online_from_status(payload, ("online",)), "presence")
        elif matches(s.topic_health_legacy, topic):
            self._on_presence(topic.rsplit("/", 1)[-1], self._online_from_status(payload, ("ok", "degraded", "online")), "health")

    @staticmethod
    def _online_from_status(payload: bytes, online_values: tuple) -> bool | None:
        raw = payload.decode("utf-8", "replace").strip()
        if not raw:
            return None   # cleared retained message = decommissioned service: treated as offline
        try:
            data = json.loads(raw)
            status = str(data.get("status", "")).lower() if isinstance(data, dict) else raw.lower()
        except ValueError:
            status = raw.strip('"').lower()
        return status in online_values

    def _on_announce(self, payload: bytes) -> None:
        try:
            data = json.loads(payload.decode("utf-8"))
        except ValueError:
            self.journal.write("rejected", reason="announce_not_json")
            return
        if not isinstance(data, dict):
            return
        manifest = data.get("manifest") if isinstance(data.get("manifest"), dict) else data
        host = data.get("host") or manifest.get("host")
        with self.lock:
            events = self.reg.announce(manifest, host=host)
        self.journal.write("announce", service_id=manifest.get("service_id"), host=host, instance=data.get("instance"))
        self._after_change(events, manifest.get("service_id"))

    def _on_presence(self, key: str, online: bool | None, source: str) -> None:
        if online is None:
            online = False
        with self.lock:
            events = self.reg.presence(key, online)
        for ev in events:
            if ev["event"] == "unknown_service":
                self.journal.write("unknown_service", key=key, source=source)
        self._after_change([e for e in events if e["event"] != "unknown_service"], key)

    def _on_registry_retained(self, payload: bytes) -> None:
        """Bootstrap from the retained snapshot (no database) — never from our own publications."""
        if self._bootstrapped:
            return
        try:
            snap = json.loads(payload.decode("utf-8"))
        except ValueError:
            return
        if not isinstance(snap, dict) or snap.get("publisher") == self.instance:
            return
        with self.lock:
            n = self.reg.load_snapshot(snap)
        self._bootstrapped = True
        self.bus.unsubscribe(self.s.topic_registry)
        log.info("registry bootstrapped from the retained snapshot: %d services", n)
        self.journal.write("bootstrap", services=n)

    # ---- changes -> events, conflicts, persistence, snapshot ---------------------------
    def _after_change(self, events: list[dict], service_id: str | None) -> None:
        if not events:
            return
        for ev in events:
            self._publish_event(ev)
            self.journal.write(ev["event"], service_id=ev.get("service_id"), **(ev.get("detail") or {}))
        self._persist(service_id)
        self._recheck_conflicts()
        self._dirty = True

    def _persist(self, service_id: str | None) -> None:
        if not service_id:
            return
        with self.lock:
            e = self.reg.find(service_id)
            row = e.row() if e else None
        if row:
            self.store.upsert(row)

    def _recheck_conflicts(self) -> None:
        with self.lock:
            appeared, resolved = self.reg.diff_conflicts()
        for c in appeared:
            ev = {"ts": self._now_iso(), "event": "conflict", "service_id": None,
                  "detail": {"kind": c["kind"], "services": c["services"], **c["detail"]}}
            self._publish_event(ev)
            self.journal.write("conflict", kind=c["kind"], services=c["services"], **c["detail"])
            self._emit_conflict_atom(c)
        for c in resolved:
            ev = {"ts": self._now_iso(), "event": "conflict_resolved", "service_id": None,
                  "detail": {"kind": c["kind"], "services": c["services"], **c["detail"]}}
            self._publish_event(ev)
            self.journal.write("conflict_resolved", kind=c["kind"], services=c["services"], **c["detail"])

    def _emit_conflict_atom(self, c: dict) -> None:
        """Optional: POST the conflict as a fact to an ingest endpoint, so downstream
        summaries (e.g. a daily briefing) can mention it. Degradable: failures are logged once."""
        cc = self.cfg.get("conflicts") or {}
        if not self.s.ingest_url or not cc.get("emit_atoms", True) or c["kind"] in (cc.get("exclude_atoms") or []):
            return
        day = self._now_iso()[:10]
        atom = {"source": "kanaloa", "kind": "conflict", "owner": "system", "type": "event",
                "occurred_at": self._now_iso(),
                "dedup_key": f"kanaloa:conflict:{c['kind']}:{','.join(sorted(c['services']))}:{day}",
                "payload": {"kind": c["kind"], "services": c["services"], **c["detail"]}}
        try:
            req = urllib.request.Request(self.s.ingest_url, data=json.dumps(atom).encode("utf-8"),
                                         headers={"Content-Type": "application/json"}, method="POST")
            with urllib.request.urlopen(req, timeout=5) as r:
                r.read()
            self._ingest_err_logged = False
        except Exception as e:
            if not self._ingest_err_logged:
                log.warning("conflict atom not ingested (%s) — continuing", e)
                self._ingest_err_logged = True

    def _publish_event(self, ev: dict) -> None:
        if self.bus.is_connected():
            self.bus.publish(self.s.topic_events, json.dumps(ev, ensure_ascii=False), retain=False)

    def publish_snapshot(self) -> None:
        with self.lock:
            snap = self.reg.snapshot(__version__, self.instance)
        if self.bus.is_connected():
            self.bus.publish(self.s.topic_registry, json.dumps(snap, ensure_ascii=False), retain=True)
            self._last_publish = time.time()
            self._dirty = False

    # ---- periodic loops -------------------------------------------------------------
    def scan_once(self) -> None:
        found = read_declared(self.s.declared_dir)
        changed = False
        for manifest, path in found:
            with self.lock:
                events = self.reg.declare(manifest, path)
            if events:
                changed = True
                self._after_change(events, manifest.get("service_id"))
        with self.lock:
            if self.reg.prune_rejected([path for _, path in found]):
                changed = True
                self._dirty = True
        if found:
            self.journal.write("scan", manifests=len(found), changed=changed)

    def lifecycle_once(self) -> None:
        with self.lock:
            events = self.reg.lifecycle(float(self.cfg["expire_declared_days"]), float(self.cfg["expire_absent_days"]))
        for ev in events:
            self._publish_event(ev)
            self.journal.write("expired", service_id=ev["service_id"], **(ev.get("detail") or {}))
            self._persist(ev["service_id"])
        if events:
            self._recheck_conflicts()
            self._dirty = True

    # ---- health / status ----------------------------------------------------------
    def send_status(self, status: str = "online") -> None:
        with self.lock:
            counters = dict(self.reg.counters)
            counters["services"] = len(self.reg.services)
            counters["conflicts"] = len(self.reg.conflicts())
            counters["rejected_now"] = len(self.reg.rejected)   # manifests rejected RIGHT NOW
        self.bus.publish(self.s.sys_status_topic, status_payload(status, __version__, self.s.heartbeat_s, counters), retain=True)
        self._status_sent = True

    def reload(self, *_):
        try:
            cfg = load_config(self.s.config_path)
        except Exception as e:
            log.error("reload refused, keeping current config: %s", e)
            return
        self.cfg = cfg
        with self.lock:
            self.reg.shared_types = dict(cfg.get("shared_types") or {})
        self._recheck_conflicts()
        self._dirty = True
        log.info("config reloaded (SIGHUP)")

    def shutdown(self, *_):
        self.stop.set()

    @staticmethod
    def _now_iso() -> str:
        return datetime.now(tz=timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")

    def run(self) -> int:
        log.info("kanaloa %s — instance %s — registry %s, events %s", __version__, self.instance,
                 self.s.topic_registry, self.s.topic_events)
        signal.signal(signal.SIGTERM, self.shutdown)
        signal.signal(signal.SIGINT, self.shutdown)
        signal.signal(signal.SIGHUP, self.reload)
        self._load_store()
        self.scan_once()
        self.bus.start()
        last_health = last_beat = last_scan = last_life = 0.0
        while not self.stop.is_set():
            now = time.time()
            connected = self.bus.is_connected()
            if now - last_health >= 15:
                touch_if(connected)
                last_health = now
            if connected and self._status_sent and now - last_beat >= self.s.heartbeat_s:
                self.send_status("online")
                last_beat = now
            if not self._bootstrapped and self._bootstrap_deadline and now >= self._bootstrap_deadline:
                self._bootstrapped = True   # nothing retained: start from what we have
                self.bus.unsubscribe(self.s.topic_registry)
                self._dirty = True
            if now - last_scan >= self.s.scan_interval_s:
                self.scan_once()
                last_scan = now
            if now - last_life >= float(self.cfg["lifecycle_check_s"]):
                self.lifecycle_once()
                last_life = now
            if connected and self._bootstrapped and (self._dirty or now - self._last_publish >= self.s.registry_republish_s):
                self.publish_snapshot()
            self.stop.wait(self.s.tick_s)
        log.info("stop requested — status offline")
        try:
            if self.bus.is_connected():
                self.send_status("offline")
                time.sleep(0.5)
        finally:
            self.bus.stop()
        return 0


def main() -> int:
    settings = Settings()
    logging.basicConfig(level=getattr(logging, settings.log_level.upper(), logging.INFO),
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    return App(settings).run()


if __name__ == "__main__":
    sys.exit(main())
