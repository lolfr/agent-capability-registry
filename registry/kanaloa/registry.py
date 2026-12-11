"""Registry: service table, status transitions, snapshot, conflict diff. Pure logic (injectable clock)."""
from __future__ import annotations

import time
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable, Optional

from . import conflicts as conflicts_mod
from .manifest import STRIP_PREFIXES, manifest_hash, normalize, validate

DECLARED, ACTIVE, ABSENT, EXPIRED = "declared", "active", "absent", "expired"


def iso(ts: Optional[float]) -> Optional[str]:
    if ts is None:
        return None
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def parse_iso(s) -> Optional[float]:
    if not s:
        return None
    try:
        return datetime.fromisoformat(str(s).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


@dataclass
class Entry:
    service_id: str
    sys_id: str
    manifest: dict
    manifest_hash: str
    status: str
    first_seen: float
    last_seen: float
    declared_path: Optional[str] = None
    host: Optional[str] = None
    last_online_at: Optional[float] = None
    last_offline_at: Optional[float] = None
    # Last disk scan where the manifest file was seen (host collector). Not persisted:
    # the scan runs at start-up, before the first lifecycle pass, and periodically after.
    declared_seen: Optional[float] = None
    # True once an MQTT announce has been received. A service made active by its health
    # signal alone never announces: its on-disk manifest stays the reference.
    announced: bool = False

    def public(self) -> dict:
        d = dict(self.manifest)
        d.update({"status": self.status, "first_seen": iso(self.first_seen), "last_seen": iso(self.last_seen),
                  "manifest_hash": self.manifest_hash, "declared_path": self.declared_path, "host": self.host,
                  "last_online_at": iso(self.last_online_at), "last_offline_at": iso(self.last_offline_at)})
        return d

    def row(self) -> dict:
        return {"service_id": self.service_id, "sys_id": self.sys_id, "role": self.manifest.get("role"),
                "domain": self.manifest.get("domain"), "manifest": self.manifest, "manifest_hash": self.manifest_hash,
                "status": self.status, "first_seen": self.first_seen, "last_seen": self.last_seen,
                "declared_path": self.declared_path, "host": self.host,
                "last_online_at": self.last_online_at, "last_offline_at": self.last_offline_at}


class Registry:
    def __init__(self, clock: Callable[[], float] = time.time):
        self.clock = clock
        self.services: dict[str, Entry] = {}
        self.pending_online: dict[str, float] = {}   # key (sys_id|service_id) seen online before any manifest
        # REJECTED on-disk manifests, by origin path. A rejection used to exist only as a
        # transient event plus a log line, repeated at every scan: six manifests stayed
        # rejected for weeks without anything showing it. It now lives here as long as the
        # faulty file exists, and is part of the snapshot.
        self.rejected: dict[str, dict] = {}
        # types with several legitimate producers: {type: reason} (config `shared_types`)
        self.shared_types: dict[str, str] = {}
        self._conflicts: dict[str, dict] = {}
        self.conflict_since: dict[str, float] = {}
        self.counters: Counter = Counter()

    # ---- helpers ----------------------------------------------------------------
    def _now(self, now: Optional[float]) -> float:
        return self.clock() if now is None else now

    def _ev(self, event: str, service_id: Optional[str], now: float, **detail) -> dict:
        self.counters[event] += 1
        return {"ts": iso(now), "event": event, "service_id": service_id, "detail": detail}

    def find(self, key: str) -> Optional[Entry]:
        """Exact service_id, else sys_id, else with a known prefix."""
        if key in self.services:
            return self.services[key]
        for e in self.services.values():
            if e.sys_id == key:
                return e
        for p in STRIP_PREFIXES:
            if p + key in self.services:
                return self.services[p + key]
        return None

    # ---- registration -----------------------------------------------------------
    def announce(self, manifest: dict, host: Optional[str] = None, now: Optional[float] = None) -> list[dict]:
        now = self._now(now)
        errs = validate(manifest)
        if errs:
            return [self._ev("rejected", (manifest or {}).get("service_id"), now, errors=errs)]
        n = normalize(manifest)
        h = manifest_hash(n)
        sid = n["service_id"]
        e = self.services.get(sid)
        events: list[dict] = []
        if e is None:
            e = Entry(sid, n["sys_id"], n, h, DECLARED, now, now, host=host or n.get("host"))
            e.announced = True
            self.services[sid] = e
            events.append(self._ev("registered", sid, now, role=n["role"], domain=n["domain"], hash=h))
        else:
            e.announced = True
            e.last_seen = now
            e.host = host or n.get("host") or e.host
            if e.manifest.get("host") != e.host:   # host is outside the hash: refresh it in the served manifest too
                e.manifest = dict(e.manifest, host=e.host)
            if e.manifest_hash != h:
                e.manifest, e.manifest_hash, e.sys_id = n, h, n["sys_id"]
                events.append(self._ev("updated", sid, now, hash=h))
            if e.status == EXPIRED:
                e.status = DECLARED   # reappearance: known again; active as soon as it reports online
        # presence seen before the manifest -> active right away
        for key in (sid, e.sys_id):
            if key in self.pending_online:
                self.pending_online.pop(key, None)
                events += self._set_online(e, now)
        return events

    def declare(self, manifest: dict, declared_path: str, now: Optional[float] = None) -> list[dict]:
        """Manifest found on disk (host collector): known without having been seen alive."""
        now = self._now(now)
        errs = validate(manifest)
        if errs:
            sid = (manifest or {}).get("service_id")
            prev = self.rejected.get(declared_path)
            self.rejected[declared_path] = {"service_id": sid, "errors": errs, "declared_path": declared_path,
                                            "since": prev["since"] if prev else now}
            if prev and prev["errors"] == errs:
                return []   # already known, already said: one event per CHANGE, not per scan
            return [self._ev("rejected", sid, now, errors=errs, declared_path=declared_path)]
        n = normalize(manifest)
        h = manifest_hash(n)
        sid = n["service_id"]
        e = self.services.get(sid)
        events: list[dict] = []
        if self.rejected.pop(declared_path, None):
            events.append(self._ev("accepted", sid, now, declared_path=declared_path))
        if e is None:
            e = Entry(sid, n["sys_id"], n, h, DECLARED, now, now, declared_path=declared_path, host=n.get("host"))
            self.services[sid] = e
            e.declared_seen = now
            events.append(self._ev("registered", sid, now, role=n["role"], domain=n["domain"], hash=h, declared=True))
        else:
            e.declared_path = declared_path
            e.declared_seen = now
            # the disk is authoritative as long as the service has never ANNOUNCED (never seen
            # alive, or seen alive through its health signal only); once it announces, the
            # announce wins
            if not e.announced and e.manifest_hash != h:
                e.manifest, e.manifest_hash, e.sys_id = n, h, n["sys_id"]
                events.append(self._ev("updated", sid, now, hash=h, declared=True))
        return events

    # ---- liveness ---------------------------------------------------------------
    def _set_online(self, e: Entry, now: float) -> list[dict]:
        e.last_online_at = now
        e.last_seen = now
        if e.status != ACTIVE:
            prev, e.status = e.status, ACTIVE
            return [self._ev("active", e.service_id, now, previous=prev)]
        return []

    def presence(self, key: str, online: bool, now: Optional[float] = None) -> list[dict]:
        """key = sys_id (<sys_prefix>/<x>/status), service_id (presence topic) or legacy health name."""
        now = self._now(now)
        e = self.find(key)
        if e is None:
            if online:
                self.pending_online[key] = now
                return [self._ev("unknown_service", key, now, online=True)]
            self.pending_online.pop(key, None)
            return []
        if online:
            return self._set_online(e, now)
        e.last_offline_at = now
        if e.status == ACTIVE:
            e.status = ABSENT
            return [self._ev("absent", e.service_id, now)]
        return []

    # ---- lifecycle --------------------------------------------------------------
    def lifecycle(self, expire_declared_days: float, expire_absent_days: float, now: Optional[float] = None) -> list[dict]:
        now = self._now(now)
        events: list[dict] = []
        for e in self.services.values():
            # A manifest still on disk is re-declared at every scan: it does not expire, even if
            # the service never announces (sensors that do not embed the client library). The
            # window runs from the last time the file was seen — i.e. from its disappearance.
            ref = e.declared_seen or e.first_seen
            if e.status == DECLARED and e.last_online_at is None and now - ref > expire_declared_days * 86400:
                e.status = EXPIRED
                events.append(self._ev("expired", e.service_id, now, reason="declared_never_seen"))
            elif e.status == ABSENT and e.last_offline_at is not None and now - e.last_offline_at > expire_absent_days * 86400:
                e.status = EXPIRED
                events.append(self._ev("expired", e.service_id, now, reason="absent_too_long"))
        return events

    # ---- rejections -------------------------------------------------------------
    def prune_rejected(self, seen_paths) -> bool:
        """Forget rejections whose file is gone from the scan. True if something changed."""
        gone = [p for p in self.rejected if p not in set(seen_paths)]
        for p in gone:
            del self.rejected[p]
        return bool(gone)

    def rejections(self) -> list[dict]:
        return [{"service_id": r["service_id"], "declared_path": r["declared_path"], "errors": list(r["errors"]),
                 "since": iso(r["since"])} for _, r in sorted(self.rejected.items())]

    # ---- conflicts --------------------------------------------------------------
    def diff_conflicts(self, now: Optional[float] = None) -> tuple[list[dict], list[dict]]:
        """Recompute; return (appeared, resolved)."""
        now = self._now(now)
        current = {c["key"]: c for c in conflicts_mod.compute(self.services, self.shared_types)}
        appeared = [c for k, c in current.items() if k not in self._conflicts]
        resolved = [c for k, c in self._conflicts.items() if k not in current]
        for c in appeared:
            self.conflict_since[c["key"]] = now
        for c in resolved:
            self.conflict_since.pop(c["key"], None)
        self._conflicts = current
        return appeared, resolved

    def conflicts(self) -> list[dict]:
        out = []
        for k, c in self._conflicts.items():
            d = {kk: vv for kk, vv in c.items() if kk != "key"}
            d["since"] = iso(self.conflict_since.get(k))
            out.append(d)
        return sorted(out, key=lambda c: (c["kind"], c["services"]))

    # ---- snapshot ---------------------------------------------------------------
    def snapshot(self, version: str, publisher: str, now: Optional[float] = None) -> dict:
        now = self._now(now)
        services = {sid: e.public() for sid, e in sorted(self.services.items()) if e.status != EXPIRED}
        types: dict[str, dict] = {}
        for sid, e in self.services.items():
            if e.status == EXPIRED:
                continue
            for p in e.manifest.get("produces", []):
                t = types.setdefault(p["type"], {"producers": [], "consumers": []})
                t["producers"].append({"service_id": sid, "level": p["level"], "schema_version": p["schema_version"],
                                       "freshness_s": p.get("freshness_s"), "precision": p.get("precision"),
                                       "status": e.status})
            for c in e.manifest.get("consumes", []):
                t = types.setdefault(c["type"], {"producers": [], "consumers": []})
                t["consumers"].append({"service_id": sid, "schema_version": c["schema_version"], "status": e.status})
        for t, reason in self.shared_types.items():
            if t in types:
                types[t]["shared"] = reason
        return {"ts": iso(now), "version": version, "publisher": publisher,
                "services": services, "types": dict(sorted(types.items())), "conflicts": self.conflicts(),
                "rejected": self.rejections(),
                "counts": {"services": len(services), "active": sum(1 for e in self.services.values() if e.status == ACTIVE),
                           "conflicts": len(self._conflicts), "rejected": len(self.rejected)}}

    # ---- persistence / bootstrap ------------------------------------------------
    def load_rows(self, rows: list[dict]) -> int:
        n = 0
        for r in rows:
            m = normalize(r["manifest"])
            sid = m["service_id"]
            if not sid or validate(m):
                continue
            self.services[sid] = Entry(sid, m["sys_id"], m, r.get("manifest_hash") or manifest_hash(m),
                                       r.get("status") or DECLARED, r["first_seen"], r["last_seen"],
                                       r.get("declared_path"), r.get("host"), r.get("last_online_at"), r.get("last_offline_at"))
            n += 1
        return n

    def load_snapshot(self, snap: dict) -> int:
        """Bootstrap from a retained snapshot (no database). Never overwrites what is already known."""
        n = 0
        for sid, s in (snap.get("services") or {}).items():
            if sid in self.services:
                continue
            m = {k: v for k, v in s.items() if k not in ("status", "first_seen", "last_seen", "manifest_hash",
                                                         "declared_path", "host", "last_online_at", "last_offline_at")}
            if validate(m):
                continue
            m = normalize(m)
            self.services[sid] = Entry(sid, m["sys_id"], m, s.get("manifest_hash") or manifest_hash(m),
                                       s.get("status") or DECLARED, parse_iso(s.get("first_seen")) or self.clock(),
                                       parse_iso(s.get("last_seen")) or self.clock(), s.get("declared_path"), s.get("host"),
                                       parse_iso(s.get("last_online_at")), parse_iso(s.get("last_offline_at")))
            n += 1
        return n
