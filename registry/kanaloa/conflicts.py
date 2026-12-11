"""Contract conflicts: detected and published, never arbitrated.

Kanaloa does not route anything, so it cannot "pick a winner". It makes a conflict
visible; the fix is a human decision followed by an edited manifest.
"""
from __future__ import annotations

from collections import defaultdict

ACTIVE = "active"
KNOWN = ("declared", "active", "absent")   # everything except expired


def _key(kind: str, services: list[str], detail_key: str) -> str:
    return f"{kind}|{','.join(sorted(services))}|{detail_key}"


def compute(entries: dict, shared=()) -> list[dict]:
    """entries: service_id -> object with .status and .manifest (normalised). Returns a list of conflicts.

    `shared`: SHARED types (config `shared_types`) where several producers are legitimate
    (e.g. `intent.ack`: every capability acknowledges the intents it rendered). For those
    types only, `producer_duplicate` is not raised. No information is lost: the snapshot
    still lists every producer and marks the type `shared`. A type that is not listed keeps
    its conflict — it is the list, owned by the registry, that grants the exception, not
    the producer."""
    known = {sid: e for sid, e in entries.items() if e.status in KNOWN}
    active = {sid: e for sid, e in known.items() if e.status == ACTIVE}
    out: list[dict] = []

    # owner_duplicate — two ACTIVE services own the same question, with overlapping (or unspecified) subjects
    owners = defaultdict(list)   # question -> [(sid, subjects)]
    for sid, e in active.items():
        for o in e.manifest.get("owns", []):
            owners[o["question"]].append((sid, set(o["subjects"])))
    for q, lst in owners.items():
        for i in range(len(lst)):
            for j in range(i + 1, len(lst)):
                (a, sa), (b, sb) = lst[i], lst[j]
                if a == b:
                    continue
                if not sa or not sb or (sa & sb):
                    subj = sorted(sa & sb) if (sa and sb) else []
                    out.append({"kind": "owner_duplicate", "services": sorted([a, b]),
                                "detail": {"question": q, "subjects": subj},
                                "key": _key("owner_duplicate", [a, b], q)})

    # producer / consumer index (known services)
    producers = defaultdict(list)   # type -> [(sid, level, schema_version, status)]
    consumers = defaultdict(list)   # type -> [(sid, schema_version)]
    for sid, e in known.items():
        for p in e.manifest.get("produces", []):
            producers[p["type"]].append((sid, p["level"], p["schema_version"], e.status))
        for c in e.manifest.get("consumes", []):
            consumers[c["type"]].append((sid, c["schema_version"]))

    # producer_duplicate — same type + same level, two ACTIVE services
    for t, lst in producers.items():
        if t in shared:
            continue
        by_level = defaultdict(list)
        for sid, lvl, sv, st in lst:
            if st == ACTIVE:
                by_level[lvl].append(sid)
        for lvl, sids in by_level.items():
            sids = sorted(set(sids))
            if len(sids) > 1:
                out.append({"kind": "producer_duplicate", "services": sids,
                            "detail": {"type": t, "level": lvl},
                            "key": _key("producer_duplicate", sids, f"{t}@{lvl}")})

    # orphan_consumer — a consumed type with no known producer
    for t, lst in consumers.items():
        if t not in producers:
            sids = sorted({sid for sid, _ in lst})
            out.append({"kind": "orphan_consumer", "services": sids, "detail": {"type": t},
                        "key": _key("orphan_consumer", sids, t)})

    # orphan_producer — a produced type nobody consumes (informational)
    for t, lst in producers.items():
        if t not in consumers:
            sids = sorted({sid for sid, *_ in lst})
            out.append({"kind": "orphan_producer", "services": sids, "detail": {"type": t},
                        "key": _key("orphan_producer", sids, t)})

    # schema_mismatch — consumer at version N, no producer at N but one above N
    for t, lst in consumers.items():
        if t not in producers:
            continue
        prod_versions = {sv for _, _, sv, _ in producers[t]}
        for sid, sv in lst:
            if sv not in prod_versions and any(pv > sv for pv in prod_versions):
                out.append({"kind": "schema_mismatch", "services": [sid],
                            "detail": {"type": t, "consumer_version": sv, "producer_versions": sorted(prod_versions)},
                            "key": _key("schema_mismatch", [sid], f"{t}@{sv}")})

    # recipe_incomplete — an ingredient of a protein is missing from the registry
    for sid, e in known.items():
        for r in e.manifest.get("recipes", []):
            missing = sorted(i for i in r["ingredients"] if i not in producers)
            if missing:
                out.append({"kind": "recipe_incomplete", "services": [sid],
                            "detail": {"protein": r["protein"], "missing": missing},
                            "key": _key("recipe_incomplete", [sid], r["protein"])})
    return out
