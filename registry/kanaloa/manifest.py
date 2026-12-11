"""Service manifest (`kanaloa.yml`): normalisation, validation, canonical hash.

A manifest is the contract a service publishes about itself: its role, the
questions it owns, the *types* of facts it produces and consumes. Types are
`domain.object` strings, never service names: a consumer subscribes to
`presence.estimate`, not to "the presence service".
"""
from __future__ import annotations

import hashlib
import json
import re

ROLES = ("sensor", "arm", "central", "consumer")
CADENCES = ("reactive", "batch")
ID_RE = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
# sys_id = the segment of `<sys_prefix>/<sys_id>/status`. Underscores are allowed because
# several existing health entities use them; the service once refused them, so a
# manifest could not name its real health entity.
SYS_ID_RE = re.compile(r"^[a-z0-9]+([-_][a-z0-9]+)*$")
TYPE_RE = re.compile(r"^[a-z0-9_]+(\.[a-z0-9_]+)+$")
VOLATILE = ("announced_at", "instance")   # set by the client library at announce time, not part of the contract
STRIP_PREFIXES = ("mln-", "lifeos-")


def derive_sys_id(service_id: str) -> str:
    for p in STRIP_PREFIXES:
        if service_id.startswith(p):
            return service_id[len(p):]
    return service_id


def _norm_type(t) -> str:
    return str(t or "").strip().lower()


def _int_or(value, default: int, bad: int = -1) -> int:
    try:
        return int(value if value is not None else default)
    except (TypeError, ValueError):
        return bad


def normalize(m: dict) -> dict:
    """Normalised copy: derived sys_id, lists present, lower-case types, typed integers."""
    n = {k: v for k, v in (m or {}).items() if k not in VOLATILE}
    sid = str(n.get("service_id") or "").strip()
    n["service_id"] = sid
    n["sys_id"] = str(n.get("sys_id") or derive_sys_id(sid)).strip()
    n["role"] = str(n.get("role") or "").strip().lower()
    n["domain"] = str(n.get("domain") or "").strip().lower()
    n["version"] = str(n.get("version") or "")
    n["cadence"] = str(n.get("cadence") or "reactive").strip().lower()
    n["priority"] = _int_or(n.get("priority"), 3)
    owns = []
    for o in (n.get("owns") or []):
        if isinstance(o, dict):
            owns.append({"question": str(o.get("question") or "").strip().lower(),
                         "subjects": sorted(str(s).strip().lower() for s in (o.get("subjects") or [])),
                         "state_topic": o.get("state_topic"), "events_topic": o.get("events_topic")})
    n["owns"] = owns
    prods = []
    for p in (n.get("produces") or []):
        if isinstance(p, dict):
            prods.append({"type": _norm_type(p.get("type")), "level": _int_or(p.get("level"), 0),
                          "schema_version": _int_or(p.get("schema_version"), 1),
                          "freshness_s": p.get("freshness_s"), "precision": p.get("precision")})
    n["produces"] = prods
    cons = []
    for c in (n.get("consumes") or []):
        if isinstance(c, dict):
            cons.append({"type": _norm_type(c.get("type")), "schema_version": _int_or(c.get("schema_version"), 1)})
        elif isinstance(c, str):
            cons.append({"type": _norm_type(c), "schema_version": 1})
    n["consumes"] = cons
    recs = []
    for r in (n.get("recipes") or []):
        if isinstance(r, dict):
            recs.append({"protein": str(r.get("protein") or "").strip().lower(),
                         "ingredients": [_norm_type(i) for i in (r.get("ingredients") or [])],
                         "window_s": r.get("window_s")})
    n["recipes"] = recs
    return n


def validate(m: dict) -> list[str]:
    """Validation errors (empty list = valid). Works on the normalised form."""
    n = normalize(m) if "sys_id" not in (m or {}) or "owns" not in (m or {}) else m
    errs = []
    if not ID_RE.match(n.get("service_id") or ""):
        errs.append("service_id missing or not kebab-case")
    if not SYS_ID_RE.match(n.get("sys_id") or ""):
        errs.append("invalid sys_id (lower case, digits, - or _)")
    if n.get("role") not in ROLES:
        errs.append(f"invalid role: {n.get('role')!r} — sensor | arm | central | consumer")
    if not n.get("domain"):
        errs.append("domain missing")
    if not n.get("version"):
        errs.append("version missing")
    if not 1 <= int(n.get("priority", -1)) <= 5:
        errs.append("priority outside 1..5")
    if n.get("cadence") not in CADENCES:
        errs.append(f"invalid cadence: {n.get('cadence')!r}")
    for p in n.get("produces", []):
        if not TYPE_RE.match(p["type"]):
            errs.append(f"invalid produces.type: {p['type']!r}")
        if p["level"] not in (0, 1, 2):
            errs.append(f"invalid produces.level for {p['type']}")
        if p["schema_version"] < 1:
            errs.append(f"invalid produces.schema_version for {p['type']}")
    for c in n.get("consumes", []):
        if not TYPE_RE.match(c["type"]):
            errs.append(f"invalid consumes.type: {c['type']!r}")
        if c["schema_version"] < 1:
            errs.append(f"invalid consumes.schema_version for {c['type']}")
    for o in n.get("owns", []):
        if not o["question"]:
            errs.append("empty owns.question")
    if n.get("recipes") and n.get("role") != "central":
        errs.append("recipes are reserved to the central role")
    for r in n.get("recipes", []):
        if not r["protein"] or not r["ingredients"]:
            errs.append("incomplete recipe (protein + ingredients required)")
        for i in r["ingredients"]:
            if not TYPE_RE.match(i):
                errs.append(f"invalid recipe ingredient: {i!r}")
    return errs


def manifest_hash(m: dict) -> str:
    n = normalize(m)
    canon = json.dumps(n, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()[:16]
