import pytest

from kanaloa.config import validate_config
from kanaloa.conflicts import compute
from kanaloa.registry import Registry


def svc(sid, role="arm", owns=None, produces=None, consumes=None, recipes=None, domain="d"):
    m = {"service_id": sid, "role": role, "domain": domain, "version": "1", "priority": 3, "cadence": "reactive",
         "owns": owns or [], "produces": produces or [], "consumes": consumes or []}
    if recipes:
        m["recipes"] = recipes
    return m


def kinds(r):
    return sorted(c["kind"] for c in compute(r.services))


def test_owner_duplicate_only_between_actives_with_overlapping_subjects():
    r = Registry()
    r.announce(svc("mln-a", owns=[{"question": "where is {subject}", "subjects": ["resident"]}]))
    r.announce(svc("mln-b", owns=[{"question": "where is {subject}", "subjects": ["resident", "child"]}]))
    assert "owner_duplicate" not in kinds(r)            # declared only
    r.presence("a", True); r.presence("b", True)
    c = [c for c in compute(r.services) if c["kind"] == "owner_duplicate"]
    assert len(c) == 1 and c[0]["services"] == ["mln-a", "mln-b"] and c[0]["detail"]["subjects"] == ["resident"]
    r.announce(svc("mln-b", owns=[{"question": "where is {subject}", "subjects": ["guest"]}]))
    assert "owner_duplicate" not in kinds(r)            # disjoint subjects


def test_producer_duplicate_same_type_same_level_actives():
    r = Registry()
    p = [{"type": "transit.eta", "level": 1, "schema_version": 1}]
    r.announce(svc("mln-a", produces=p)); r.announce(svc("mln-b", produces=p))
    r.announce(svc("mln-c", consumes=[{"type": "transit.eta", "schema_version": 1}]))
    r.presence("a", True); r.presence("b", True)
    dup = [c for c in compute(r.services) if c["kind"] == "producer_duplicate"]
    assert len(dup) == 1 and dup[0]["services"] == ["mln-a", "mln-b"] and dup[0]["detail"]["type"] == "transit.eta"
    r.presence("b", False)
    assert "producer_duplicate" not in kinds(r)


def test_orphans_and_schema_mismatch():
    r = Registry()
    r.announce(svc("mln-p", produces=[{"type": "geo.position", "level": 0, "schema_version": 2}]))
    r.announce(svc("mln-c", consumes=[{"type": "geo.position", "schema_version": 1},
                                      {"type": "nobody.makes", "schema_version": 1}]))
    r.announce(svc("mln-q", produces=[{"type": "lonely.type", "level": 1, "schema_version": 1}]))
    ks = kinds(r)
    assert "orphan_consumer" in ks and "orphan_producer" in ks and "schema_mismatch" in ks
    sm = [c for c in compute(r.services) if c["kind"] == "schema_mismatch"][0]
    assert sm["detail"] == {"type": "geo.position", "consumer_version": 1, "producer_versions": [2]}
    r.announce(svc("mln-p", produces=[{"type": "geo.position", "level": 0, "schema_version": 1}]))
    assert "schema_mismatch" not in kinds(r)


def test_recipe_incomplete_for_central():
    r = Registry()
    r.announce(svc("mln-brain", role="central",
                   recipes=[{"protein": "briefing", "ingredients": ["presence.estimate", "weather.day"], "window_s": 3600}]))
    r.announce(svc("mln-presence", produces=[{"type": "presence.estimate", "level": 1, "schema_version": 1}]))
    c = [c for c in compute(r.services) if c["kind"] == "recipe_incomplete"]
    assert len(c) == 1 and c[0]["detail"]["missing"] == ["weather.day"]


def test_diff_conflicts_appear_then_resolve():
    r = Registry()
    r.announce(svc("mln-c", consumes=[{"type": "x.y", "schema_version": 1}]))
    appeared, resolved = r.diff_conflicts()
    assert [c["kind"] for c in appeared] == ["orphan_consumer"] and resolved == []
    assert r.conflicts()[0]["since"] is not None
    r.announce(svc("mln-p", produces=[{"type": "x.y", "level": 0, "schema_version": 1}]))
    appeared, resolved = r.diff_conflicts()
    assert [c["kind"] for c in resolved] == ["orphan_consumer"] and appeared == []
    assert r.conflicts() == []


def test_producer_replaced_consumer_unchanged():
    """The core promise: a consumer names a TYPE. Replacing its producer is a registry event
    (temporary duplicate, then resolved), never a change on the consumer side."""
    r = Registry()
    consumer = svc("mln-notifier", role="consumer", consumes=[{"type": "presence.estimate", "schema_version": 1}])
    r.announce(consumer); r.presence("notifier", True)
    r.announce(svc("mln-old", produces=[{"type": "presence.estimate", "level": 1, "schema_version": 1}]))
    r.presence("old", True)
    r.diff_conflicts()
    assert r.conflicts() == []
    r.announce(svc("mln-new", produces=[{"type": "presence.estimate", "level": 1, "schema_version": 1}]))
    r.presence("new", True)
    appeared, _ = r.diff_conflicts()
    assert [c["kind"] for c in appeared] == ["producer_duplicate"]
    r.presence("old", False)
    _, resolved = r.diff_conflicts()
    assert [c["kind"] for c in resolved] == ["producer_duplicate"]
    producers = r.snapshot("0", "t")["types"]["presence.estimate"]["producers"]
    assert [(p["service_id"], p["status"]) for p in producers if p["status"] == "active"] == [("mln-new", "active")]
    assert r.services["mln-notifier"].manifest["consumes"] == [{"type": "presence.estimate", "schema_version": 1}]


# ── shared types ───────────────────────────────────────────────────────────────

def test_shared_type_raises_no_duplicate_but_stays_visible():
    def s(sid, t):
        return {"service_id": sid, "role": "sensor", "domain": "intent", "version": "1",
                "produces": [{"type": t, "level": 0, "schema_version": 1}], "consumes": []}

    r = Registry()
    for sid in ("mln-a", "mln-b"):
        r.announce(s(sid, "intent.ack"))
        r.presence(sid, True)
    r.diff_conflicts()
    assert [c["kind"] for c in r.conflicts() if c["kind"] == "producer_duplicate"] == ["producer_duplicate"]
    # declared shared: no conflict any more, but both producers stay listed and the type is marked
    r.shared_types = {"intent.ack": "each capability acknowledges"}
    r.diff_conflicts()
    assert not [c for c in r.conflicts() if c["kind"] == "producer_duplicate"]
    t = r.snapshot("0", "t")["types"]["intent.ack"]
    assert t["shared"] == "each capability acknowledges" and len(t["producers"]) == 2
    # ANOTHER duplicated type keeps its conflict: the list grants the exception type by type
    for sid in ("mln-c", "mln-d"):
        r.announce(s(sid, "presence.estimate"))
        r.presence(sid, True)
    r.diff_conflicts()
    assert [c["detail"]["type"] for c in r.conflicts() if c["kind"] == "producer_duplicate"] == ["presence.estimate"]


def test_shared_types_require_a_reason():
    assert validate_config({"shared_types": {"Intent.Ack": " ok "}})["shared_types"] == {"intent.ack": "ok"}
    with pytest.raises(ValueError):
        validate_config({"shared_types": {"intent.ack": ""}})
    with pytest.raises(ValueError):
        validate_config({"shared_types": ["intent.ack"]})
