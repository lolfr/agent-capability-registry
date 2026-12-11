"""kanaloa_client — client library of the Kanaloa control plane.

One file, meant to be copied into a service (no package to install). Dependencies:
paho-mqtt 2.x, PyYAML; `jsonschema` is optional (an equivalent hand-written validation
always runs).

What the library does for a service, without the service knowing Kanaloa by name:
  - load_manifest(path)            read + validate `kanaloa.yml`, set `sys_id` and defaults
  - announce(client, manifest)      publish the manifest on the announce topic (on EVERY connection)
  - Registry                        in-memory table: retained snapshot + deltas; resolve(type), owner(question)
  - publish_state(...)              retained state that always carries ts / source / confidence
  - emit_atom(...)                  POST a fact ("atom") to an ingest endpoint, level + lineage in `context`
  - connect(...)                    all-in-one helper for a service without its own paho client

MQTT contract:
  lifeos/kanaloa/announce            QoS 1, not retained — manifest + announced_at (+ host, instance)
  lifeos/kanaloa/registry            retained — full snapshot {ts, version, services, types, conflicts}
  lifeos/kanaloa/events              not retained — deltas {ts, event, service_id, detail}
  lifeos/sys/{sys_id}/status         retained — {"status": "online"|"offline"} (LWT)
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import socket
import threading
import time
import urllib.error
import urllib.request
from copy import deepcopy
from datetime import datetime, timezone
from typing import Any, Callable, Optional

import yaml

__version__ = "0.1.0"
log = logging.getLogger("kanaloa_client")

# ── defaults (name-agnostic: overridden by parameter; the environment only sets defaults) ──────────
DEFAULT_ANNOUNCE_TOPIC = os.environ.get("KANALOA_ANNOUNCE_TOPIC", "lifeos/kanaloa/announce")
DEFAULT_REGISTRY_TOPIC = os.environ.get("KANALOA_REGISTRY_TOPIC", "lifeos/kanaloa/registry")
DEFAULT_EVENTS_TOPIC = os.environ.get("KANALOA_EVENTS_TOPIC", "lifeos/kanaloa/events")
DEFAULT_SYS_PREFIX = os.environ.get("KANALOA_SYS_PREFIX", "lifeos/sys")
DEFAULT_INGEST_URL = os.environ.get("KANALOA_INGEST_URL", "")

ROLES = ("sensor", "arm", "central", "consumer")
CADENCES = ("reactive", "batch")
LEVELS = (0, 1, 2)
STATUSES = ("declared", "active", "absent", "expired")
STATUS_ORDER = {"active": 0, "declared": 1, "absent": 2, "expired": 3}
ROOT_KEYS = {"service_id", "sys_id", "role", "domain", "version", "host", "priority", "cadence",
             "owns", "produces", "consumes", "recipes"}
ROOT_EXTRA_OK = {"announced_at", "host", "instance"}          # announce enrichments, never hashed
HASH_EXCLUDE = {"announced_at", "host", "instance"}

_SERVICE_ID_RE = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
_DOMAIN_RE = re.compile(r"^[a-z0-9_]+$")
_TYPE_RE = re.compile(r"^[a-z0-9_]+(\.[a-z0-9_]+)+$")        # domain.object(.sub_object)


class ManifestError(ValueError):
    """Invalid manifest: readable message, one cause at a time."""


# ── time ─────────────────────────────────────────────────────────────────────────────────────────────
def now_iso(ts: Optional[float] = None) -> str:
    t = time.time() if ts is None else float(ts)
    return datetime.fromtimestamp(t, tz=timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _iso_or_now(value) -> str:
    if value is None:
        return now_iso()
    if isinstance(value, (int, float)):
        return now_iso(value)
    if isinstance(value, datetime):
        v = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
        return v.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    return str(value)


# ── manifest ─────────────────────────────────────────────────────────────────────────────────────────
def default_sys_id(service_id: str) -> str:
    for prefix in ("mln-", "lifeos-"):
        if service_id.startswith(prefix):
            return service_id[len(prefix):]
    return service_id


def _req(cond: bool, msg: str) -> None:
    if not cond:
        raise ManifestError(msg)


def validate_manifest(m: Any) -> dict:
    """Hand-written (complete) validation — always run; jsonschema on top when available.
    Returns a normalised COPY with defaults set (sys_id, priority, cadence, lists)."""
    _req(isinstance(m, dict), "manifest: not a mapping")
    unknown = set(m) - ROOT_KEYS - ROOT_EXTRA_OK - {k for k in m if str(k).startswith("x_")}
    _req(not unknown, f"manifest: unknown keys {sorted(unknown)}")
    sid = m.get("service_id")
    _req(isinstance(sid, str) and _SERVICE_ID_RE.match(sid) is not None,
         f"service_id: kebab-case expected ({sid!r})")
    _req(m.get("role") in ROLES, f"role: {m.get('role')!r} not in {ROLES}")
    dom = m.get("domain")
    _req(isinstance(dom, str) and _DOMAIN_RE.match(dom) is not None, f"domain: {dom!r} (lower case/digits/_)")
    _req(isinstance(m.get("version"), (str, int, float)) and str(m.get("version")).strip() != "",
         "version: required")
    out: dict = deepcopy(m)
    out["version"] = str(m["version"])
    sys_id = m.get("sys_id") or default_sys_id(sid)
    _req(isinstance(sys_id, str) and _SERVICE_ID_RE.match(sys_id.replace("_", "-")) is not None,
         f"sys_id: {sys_id!r}")
    out["sys_id"] = sys_id
    if "host" in m:
        _req(isinstance(m["host"], str), "host: string expected")
    prio = m.get("priority", 3)
    _req(isinstance(prio, int) and not isinstance(prio, bool) and 1 <= prio <= 5, f"priority: integer 1..5 ({prio!r})")
    out["priority"] = prio
    cad = m.get("cadence", "reactive")
    _req(cad in CADENCES, f"cadence: {cad!r} not in {CADENCES}")
    out["cadence"] = cad

    for key in ("owns", "produces", "consumes", "recipes"):
        val = m.get(key, [])
        _req(val is None or isinstance(val, list), f"{key}: list expected")
        out[key] = list(val or [])

    for i, o in enumerate(out["owns"]):
        _req(isinstance(o, dict) and isinstance(o.get("question"), str) and o["question"].strip(),
             f"owns[{i}]: question required")
        subjects = o.get("subjects", [])
        _req(isinstance(subjects, list) and all(isinstance(s, str) for s in subjects),
             f"owns[{i}].subjects: list of strings")
        o["subjects"] = list(subjects)
        for tk in ("state_topic", "events_topic"):
            if tk in o:
                _req(isinstance(o[tk], str) and o[tk], f"owns[{i}].{tk}: string expected")

    for i, p in enumerate(out["produces"]):
        _req(isinstance(p, dict) and isinstance(p.get("type"), str) and _TYPE_RE.match(p["type"]) is not None,
             f"produces[{i}].type: domain.object form expected ({p.get('type') if isinstance(p, dict) else p!r})")
        lvl = p.get("level", 0)
        _req(isinstance(lvl, int) and not isinstance(lvl, bool) and lvl in LEVELS, f"produces[{i}].level: 0|1|2 ({lvl!r})")
        p["level"] = lvl
        sv = p.get("schema_version", 1)
        _req(isinstance(sv, int) and not isinstance(sv, bool) and sv >= 1, f"produces[{i}].schema_version: integer >= 1")
        p["schema_version"] = sv
        if "freshness_s" in p:
            _req(isinstance(p["freshness_s"], (int, float)) and p["freshness_s"] >= 0, f"produces[{i}].freshness_s: number >= 0")
        if "precision" in p:
            _req(isinstance(p["precision"], str), f"produces[{i}].precision: string expected")

    for i, c in enumerate(out["consumes"]):
        _req(isinstance(c, dict) and isinstance(c.get("type"), str) and _TYPE_RE.match(c["type"]) is not None,
             f"consumes[{i}].type: domain.object form expected ({c.get('type') if isinstance(c, dict) else c!r})")
        sv = c.get("schema_version", 1)
        _req(isinstance(sv, int) and not isinstance(sv, bool) and sv >= 1, f"consumes[{i}].schema_version: integer >= 1")
        c["schema_version"] = sv

    if out["recipes"]:
        _req(out["role"] == "central", "recipes: reserved to the central role")
        for i, r in enumerate(out["recipes"]):
            _req(isinstance(r, dict) and isinstance(r.get("protein"), str) and r["protein"].strip(),
                 f"recipes[{i}].protein: required")
            ing = r.get("ingredients", [])
            _req(isinstance(ing, list) and ing and all(isinstance(t, str) and _TYPE_RE.match(t) for t in ing),
                 f"recipes[{i}].ingredients: non-empty list of domain.object types")
            if "window_s" in r:
                _req(isinstance(r["window_s"], (int, float)) and r["window_s"] > 0, f"recipes[{i}].window_s: number > 0")
    return out


def _schema_path() -> Optional[str]:
    env = os.environ.get("KANALOA_SCHEMA_PATH")
    here = os.path.dirname(os.path.abspath(__file__))
    for cand in ([env] if env else []) + [os.path.join(here, "..", "schema", "kanaloa.schema.json"),
                                          os.path.join(here, "kanaloa.schema.json"),
                                          "/schema/kanaloa.schema.json"]:
        if cand and os.path.exists(cand):
            return cand
    return None


def validate_with_schema(manifest: dict) -> bool:
    """jsonschema validation if both the library and the schema file are available; else False (silent).
    Raises ManifestError if the schema refuses."""
    try:
        import jsonschema  # type: ignore
    except Exception:
        return False
    path = _schema_path()
    if not path:
        return False
    with open(path, "r", encoding="utf-8") as fh:
        schema = json.load(fh)
    try:
        jsonschema.validate(manifest, schema)
    except jsonschema.ValidationError as e:  # type: ignore[attr-defined]
        raise ManifestError(f"schema: {e.message}") from None
    return True


def load_manifest(path: str) -> dict:
    """YAML -> validated and normalised dict (defaults set). Raises ManifestError / OSError."""
    with open(path, "r", encoding="utf-8") as fh:
        raw = yaml.safe_load(fh)
    manifest = validate_manifest(raw)
    validate_with_schema(manifest)
    return manifest


def manifest_hash(manifest: dict) -> str:
    """sha1 of the canonical JSON (sorted keys), without the announce enrichments."""
    clean = {k: v for k, v in manifest.items() if k not in HASH_EXCLUDE}
    blob = json.dumps(clean, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha1(blob.encode("utf-8")).hexdigest()


# ── publishing ──────────────────────────────────────────────────────────────────────────────────────
def _publish(client, topic: str, body: dict, retain: bool, qos: int = 1) -> bool:
    try:
        info = client.publish(topic, json.dumps(body, ensure_ascii=False), qos=qos, retain=retain)
        rc = getattr(info, "rc", 0)
        if rc != 0:
            log.warning("publish %s rc=%s", topic, rc)
        return rc == 0
    except Exception as e:  # noqa: BLE001 — the library never kills its host service
        log.warning("publish %s: %s", topic, e)
        return False


def announce(client, manifest: dict, topic: str = DEFAULT_ANNOUNCE_TOPIC,
             host: Optional[str] = None, instance: Optional[str] = None) -> bool:
    """Publish the enriched manifest (announced_at, host, instance). Call on EVERY (re)connection."""
    body = dict(manifest)
    body["announced_at"] = now_iso()
    body["host"] = host or manifest.get("host") or socket.gethostname()
    body["instance"] = instance or os.environ.get("HOSTNAME") or f"pid-{os.getpid()}"
    ok = _publish(client, topic, body, retain=False)
    if ok:
        log.info("announce %s (%s, %s) -> %s", manifest.get("service_id"), manifest.get("role"), body["host"], topic)
    return ok


def publish_state(client, topic: str, payload: dict, source: str, confidence: Optional[float] = None,
                  ts=None, qos: int = 1) -> bool:
    """Retained state: adds ts (ISO Z), source, confidence. Every state message says when, who, how sure."""
    body = dict(payload or {})
    body["ts"] = _iso_or_now(ts)
    body["source"] = source
    if confidence is not None:
        body["confidence"] = float(confidence)
    elif "confidence" not in body:
        body["confidence"] = None
    return _publish(client, topic, body, retain=True, qos=qos)


# ── atoms (through an ingest endpoint, never straight into a database) ─────────────────────────────
def emit_atom(source: str, kind: str, payload: dict, level: int = 0, lineage=(), atom_type: Optional[str] = None,
              occurred_at=None, owner: Optional[str] = None, dedup_key: Optional[str] = None,
              ingest_type: Optional[str] = None, context: Optional[dict] = None,
              ingest_url: Optional[str] = None, timeout: float = 5.0) -> Optional[dict]:
    """POST to the ingest endpoint. level (0/1/2) + lineage (parent ids) + atom_type travel in `context`.
    Returns the JSON response ({atom_id, dedup_key, was_insert…}) or None on failure (never raises)."""
    url = ingest_url or DEFAULT_INGEST_URL
    if not url:
        log.warning("emit_atom %s/%s: no ingest URL configured (KANALOA_INGEST_URL)", source, kind)
        return None
    if level not in LEVELS:
        log.warning("emit_atom: level %r outside {0,1,2} — set to 0", level)
        level = 0
    ctx = dict(context or {})
    ctx["level"] = int(level)
    ctx["lineage"] = [int(x) for x in (lineage or ()) if x is not None]
    if atom_type:
        ctx["atom_type"] = atom_type
    body: dict = {"source": source, "kind": kind, "payload": payload or {}, "occurred_at": _iso_or_now(occurred_at),
                  "context": ctx}
    if owner:
        body["owner"] = owner
    if dedup_key:
        body["dedup_key"] = dedup_key
    if ingest_type:
        body["type"] = ingest_type
    data = json.dumps(body, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url, data=data, method="POST",
                                 headers={"Content-Type": "application/json", "User-Agent": f"kanaloa_client/{__version__}"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read().decode("utf-8")
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        log.warning("emit_atom %s/%s: HTTP %s", source, kind, e.code)
    except Exception as e:  # noqa: BLE001
        log.warning("emit_atom %s/%s: %s", source, kind, e)
    return None


# ── in-memory registry ──────────────────────────────────────────────────────────────────────────────
class Registry:
    """Local copy of the registry: retained snapshot on subscribe, then deltas. Thread-safe (lock)."""

    def __init__(self, on_change: Optional[Callable[[str, dict], None]] = None):
        self._lock = threading.RLock()
        self._services: dict[str, dict] = {}
        self._conflicts: list[dict] = []
        self._ts: Optional[str] = None
        self._version: Optional[str] = None
        self.ready = threading.Event()
        self.on_change = on_change
        self.registry_topic = DEFAULT_REGISTRY_TOPIC
        self.events_topic = DEFAULT_EVENTS_TOPIC

    # -- subscription ------------------------------------------------------------------------------
    def subscribe(self, client, registry_topic: str = DEFAULT_REGISTRY_TOPIC,
                  events_topic: str = DEFAULT_EVENTS_TOPIC, qos: int = 1) -> None:
        """Call from the service's on_connect (idempotent): per-topic callbacks + subscribe."""
        self.registry_topic, self.events_topic = registry_topic, events_topic
        client.message_callback_add(registry_topic, self._on_registry)
        client.message_callback_add(events_topic, self._on_event)
        client.subscribe([(registry_topic, qos), (events_topic, qos)])

    def resubscribe(self, client, qos: int = 1) -> None:
        client.subscribe([(self.registry_topic, qos), (self.events_topic, qos)])

    # -- paho callbacks ----------------------------------------------------------------------------
    def _on_registry(self, client, userdata, msg) -> None:
        try:
            snap = json.loads(msg.payload.decode("utf-8")) if msg.payload else None
        except Exception as e:  # noqa: BLE001
            log.warning("registry: unreadable payload (%s)", e)
            return
        if not isinstance(snap, dict):
            return
        self.apply_snapshot(snap)

    def _on_event(self, client, userdata, msg) -> None:
        try:
            ev = json.loads(msg.payload.decode("utf-8"))
        except Exception as e:  # noqa: BLE001
            log.warning("events: unreadable payload (%s)", e)
            return
        if isinstance(ev, dict):
            self.apply_event(ev)

    # -- applying ----------------------------------------------------------------------------------
    def apply_snapshot(self, snap: dict) -> None:
        with self._lock:
            services = snap.get("services") or {}
            self._services = {sid: dict(rec) for sid, rec in services.items() if isinstance(rec, dict)}
            self._conflicts = list(snap.get("conflicts") or [])
            self._ts = snap.get("ts")
            self._version = snap.get("version")
        self.ready.set()
        self._notify("registry", snap)

    def apply_event(self, ev: dict) -> None:
        event = ev.get("event")
        sid = ev.get("service_id")
        detail = ev.get("detail") or {}
        with self._lock:
            if event in ("registered", "updated"):
                rec = detail.get("service")
                if isinstance(rec, dict):
                    self._services[sid] = dict(rec)
                elif sid in self._services and isinstance(detail.get("manifest"), dict):
                    self._services[sid].update(detail["manifest"])
            elif event in ("active", "absent", "expired") and sid in self._services:
                self._services[sid]["status"] = event
                if "last_seen" in detail:
                    self._services[sid]["last_seen"] = detail["last_seen"]
            elif event == "conflict":
                c = dict(detail)
                c.setdefault("since", ev.get("ts"))
                key = (c.get("kind"), tuple(sorted(c.get("services") or [])), c.get("detail"))
                if key not in {(x.get("kind"), tuple(sorted(x.get("services") or [])), x.get("detail")) for x in self._conflicts}:
                    self._conflicts.append(c)
            if ev.get("ts"):
                self._ts = ev["ts"]
        self._notify(event or "event", ev)

    def _notify(self, kind: str, data: dict) -> None:
        if self.on_change:
            try:
                self.on_change(kind, data)
            except Exception as e:  # noqa: BLE001
                log.warning("on_change: %s", e)

    # -- reading -----------------------------------------------------------------------------------
    def wait(self, timeout: Optional[float] = None) -> bool:
        return self.ready.wait(timeout)

    def snapshot(self) -> dict:
        with self._lock:
            types: dict[str, dict] = {}
            for sid, rec in self._services.items():
                for p in rec.get("produces") or []:
                    types.setdefault(p.get("type"), {"producers": [], "consumers": []})["producers"].append(sid)
                for c in rec.get("consumes") or []:
                    types.setdefault(c.get("type"), {"producers": [], "consumers": []})["consumers"].append(sid)
            return {"ts": self._ts, "version": self._version, "services": deepcopy(self._services),
                    "types": types, "conflicts": deepcopy(self._conflicts)}

    def service(self, service_id: str) -> Optional[dict]:
        with self._lock:
            rec = self._services.get(service_id)
            return deepcopy(rec) if rec else None

    def resolve(self, atom_type: str) -> list[dict]:
        """Who produces this type — active first, then declared, absent, expired.

        This is the call behind "a producer replaced, the consumer unchanged": a consumer
        asks for a TYPE and gets whichever service currently provides it."""
        out = []
        with self._lock:
            for sid, rec in self._services.items():
                for p in rec.get("produces") or []:
                    if p.get("type") == atom_type:
                        out.append({"service_id": sid, "status": rec.get("status", "declared"),
                                    "level": p.get("level", 0), "schema_version": p.get("schema_version", 1),
                                    "freshness_s": p.get("freshness_s"), "precision": p.get("precision"),
                                    "role": rec.get("role"), "domain": rec.get("domain")})
        out.sort(key=lambda x: (STATUS_ORDER.get(x["status"], 9), x["service_id"]))
        return out

    def owner(self, question: str, subject: Optional[str] = None) -> Optional[dict]:
        """The owner (active preferred) of a question, for a given subject if specified."""
        q = question.strip().casefold()
        cands = []
        with self._lock:
            for sid, rec in self._services.items():
                for o in rec.get("owns") or []:
                    if str(o.get("question", "")).strip().casefold() != q:
                        continue
                    subjects = o.get("subjects") or []
                    if subject is not None and subjects and subject not in subjects:
                        continue
                    cands.append({"service_id": sid, "status": rec.get("status", "declared"),
                                  "question": o.get("question"), "subjects": list(subjects),
                                  "state_topic": o.get("state_topic"), "events_topic": o.get("events_topic")})
        if not cands:
            return None
        cands.sort(key=lambda x: (STATUS_ORDER.get(x["status"], 9), x["service_id"]))
        return cands[0]

    def conflicts(self) -> list[dict]:
        with self._lock:
            return deepcopy(self._conflicts)


# ── all-in-one helper ───────────────────────────────────────────────────────────────────────────────
def connect(manifest_path: str, host: str, port: int, user: Optional[str] = None, password: Optional[str] = None,
            client_id: Optional[str] = None, sys_status_topic: Optional[str] = None,
            on_message: Optional[Callable] = None, announce_topic: str = DEFAULT_ANNOUNCE_TOPIC,
            registry_topic: str = DEFAULT_REGISTRY_TOPIC, events_topic: str = DEFAULT_EVENTS_TOPIC,
            keepalive: int = 30, start: bool = True):
    """For a service WITHOUT a paho client: offline LWT set before connect, then on every
    (re)connection a retained online status + announce + registry subscription. Returns (client, registry).
    Services that already have a client only need announce() + Registry.subscribe()."""
    import paho.mqtt.client as mqtt

    manifest = load_manifest(manifest_path)
    sid, sys_id = manifest["service_id"], manifest["sys_id"]
    status_topic = sys_status_topic or f"{DEFAULT_SYS_PREFIX}/{sys_id}/status"
    registry = Registry()
    client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=client_id or sid, clean_session=True)
    if user:
        client.username_pw_set(user, password)
    client.reconnect_delay_set(1, 30)
    client.will_set(status_topic, json.dumps({"status": "offline", "service": sys_id}), qos=1, retain=True)

    def _on_connect(c, userdata, flags, reason_code, properties=None):
        if reason_code != 0:
            log.error("[%s] connection refused: %s", sid, reason_code)
            return
        _publish(c, status_topic, {"status": "online", "service": sys_id, "version": manifest["version"],
                                   "ts": now_iso()}, retain=True)
        announce(c, manifest, topic=announce_topic)
        registry.subscribe(c, registry_topic, events_topic)
        log.info("[%s] connected to %s:%s — status, announce, registry", sid, host, port)

    client.on_connect = _on_connect
    if on_message is not None:
        client.on_message = on_message
    client.user_data_set({"manifest": manifest, "registry": registry, "status_topic": status_topic})
    if start:
        client.connect_async(host, port, keepalive=keepalive)
        client.loop_start()
    return client, registry


__all__ = ["ManifestError", "Registry", "announce", "connect", "default_sys_id", "emit_atom", "load_manifest",
           "manifest_hash", "now_iso", "publish_state", "validate_manifest", "validate_with_schema", "__version__"]
