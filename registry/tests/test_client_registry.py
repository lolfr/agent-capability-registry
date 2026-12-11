import kanaloa_client as kan
from fakes import PRESENCE, FakeClient

SNAP = {
    "ts": "2026-09-03T18:00:00Z", "version": "0.1.0",
    "services": {
        "mln-presence": {**PRESENCE, "status": "active", "first_seen": "2026-09-03T09:00:00Z", "last_seen": "2026-09-03T18:00:00Z"},
        "mln-assistant": {"service_id": "mln-assistant", "role": "central", "domain": "synthesis", "version": "x", "status": "declared",
                          "produces": [{"type": "presence.estimate", "level": 1, "schema_version": 1, "precision": "zone"}],
                          "owns": [{"question": "where is {subject}", "subjects": ["resident"]}], "consumes": []},
        "mln-intent": {"service_id": "mln-intent", "role": "consumer", "domain": "intent", "version": "0.1.1", "status": "active",
                       "consumes": [{"type": "presence.estimate", "schema_version": 1}], "produces": [], "owns": []},
    },
    "conflicts": [{"kind": "producer_duplicate", "detail": "presence.estimate@1", "services": ["mln-assistant", "mln-presence"],
                   "since": "2026-09-03T18:00:00Z"}],
}


def _registry_with_snapshot():
    c = FakeClient(); r = kan.Registry(); r.subscribe(c)
    c.deliver("lifeos/kanaloa/registry", SNAP)
    return c, r


def test_subscribe_registers_callbacks_and_topics():
    c = FakeClient(); r = kan.Registry(); r.subscribe(c)
    assert set(c.callbacks) == {"lifeos/kanaloa/registry", "lifeos/kanaloa/events"}
    assert c.subscribed[-1] == [("lifeos/kanaloa/registry", 1), ("lifeos/kanaloa/events", 1)]
    assert not r.ready.is_set()


def test_snapshot_loads_table_and_types_index():
    c, r = _registry_with_snapshot()
    assert r.ready.is_set() and r.wait(0)
    snap = r.snapshot()
    assert set(snap["services"]) == {"mln-presence", "mln-assistant", "mln-intent"}
    assert snap["types"]["presence.estimate"] == {"producers": ["mln-presence", "mln-assistant"], "consumers": ["mln-intent"]}
    assert snap["conflicts"][0]["kind"] == "producer_duplicate"
    assert r.service("mln-presence")["status"] == "active" and r.service("nope") is None


def test_resolve_active_first():
    _, r = _registry_with_snapshot()
    res = r.resolve("presence.estimate")
    assert [x["service_id"] for x in res] == ["mln-presence", "mln-assistant"]
    assert res[0]["freshness_s"] == 60 and res[0]["precision"] == "room" and res[0]["level"] == 1
    assert r.resolve("nope.type") == []


def test_owner_prefers_active_and_filters_subject():
    _, r = _registry_with_snapshot()
    o = r.owner("Where is {subject}", subject="child")
    assert o["service_id"] == "mln-presence" and o["state_topic"] == "home/presence/{subject}"
    assert r.owner("where is {subject}")["service_id"] == "mln-presence"      # no subject: active first
    assert r.owner("what time is it") is None


def test_events_apply_deltas_and_notify():
    c, r = _registry_with_snapshot()
    seen = []
    r.on_change = lambda kind, data: seen.append(kind)
    c.deliver("lifeos/kanaloa/events", {"ts": "2026-09-03T18:01:00Z", "event": "absent", "service_id": "mln-presence",
                                        "detail": {"last_seen": "2026-09-03T18:01:00Z"}})
    assert r.service("mln-presence")["status"] == "absent"
    assert r.resolve("presence.estimate")[0]["service_id"] == "mln-assistant"   # no active one left: declared goes first
    c.deliver("lifeos/kanaloa/events", {"ts": "2026-09-03T18:02:00Z", "event": "registered", "service_id": "lifeos-relay",
                                        "detail": {"service": {"service_id": "lifeos-relay", "role": "consumer", "domain": "migration",
                                                               "version": "0.1.0", "status": "active", "produces": [], "consumes": [], "owns": []}}})
    assert r.service("lifeos-relay")["status"] == "active"
    c.deliver("lifeos/kanaloa/events", {"ts": "2026-09-03T18:03:00Z", "event": "conflict", "service_id": "mln-intent",
                                        "detail": {"kind": "orphan_consumer", "detail": "intent.ack", "services": ["mln-intent"]}})
    c.deliver("lifeos/kanaloa/events", {"ts": "2026-09-03T18:03:05Z", "event": "conflict", "service_id": "mln-intent",
                                        "detail": {"kind": "orphan_consumer", "detail": "intent.ack", "services": ["mln-intent"]}})
    assert len(r.conflicts()) == 2                                             # de-duplicated
    assert r.conflicts()[-1]["since"] == "2026-09-03T18:03:00Z"
    assert seen == ["absent", "registered", "conflict", "conflict"]
    assert r.snapshot()["ts"] == "2026-09-03T18:03:05Z"


def test_garbage_payloads_are_ignored():
    c = FakeClient(); r = kan.Registry(); r.subscribe(c)
    c.deliver("lifeos/kanaloa/registry", b"not json")
    c.deliver("lifeos/kanaloa/events", b"{}")
    assert not r.ready.is_set() and r.snapshot()["services"] == {}


def test_publish_state_adds_ts_source_confidence():
    c = FakeClient()
    assert kan.publish_state(c, "home/presence/resident", {"zone": "home"}, source="presence", confidence=0.87) is True
    topic, body, qos, retain = c.published[-1]
    assert topic == "home/presence/resident" and retain is True and qos == 1
    assert body["zone"] == "home" and body["source"] == "presence" and body["confidence"] == 0.87 and body["ts"].endswith("Z")
    kan.publish_state(c, "t", {"a": 1}, source="s", ts=1788440000)
    assert c.published[-1][1]["ts"] == "2026-09-03T12:53:20Z" and c.published[-1][1]["confidence"] is None
