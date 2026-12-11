from kanaloa.manifest import manifest_hash, normalize, validate
from kanaloa.registry import ABSENT, ACTIVE, DECLARED, EXPIRED, Registry
from kanaloa.scan import read_declared
from kanaloa.store import MySQLStore, NullStore, make_store


def arm(sid="mln-presence", **over):
    m = {"service_id": sid, "role": "arm", "domain": "presence", "version": "0.1.0", "host": "host-a",
         "priority": 2, "cadence": "reactive",
         "owns": [{"question": "where is {subject}", "subjects": ["resident", "child"], "state_topic": "home/presence/{subject}"}],
         "produces": [{"type": "presence.estimate", "level": 1, "schema_version": 1, "freshness_s": 60, "precision": "room"}],
         "consumes": [{"type": "phone.focus", "schema_version": 1}]}
    m.update(over)
    return m


class Clock:
    def __init__(self, t=1_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


def events(evs):
    return [e["event"] for e in evs]


def test_validate_and_normalize():
    assert validate(arm()) == []
    n = normalize(arm())
    assert n["sys_id"] == "presence" and n["owns"][0]["subjects"] == ["child", "resident"]
    assert validate({"service_id": "Bad Id", "role": "god"}) != []
    assert "recipes are reserved to the central role" in " ".join(validate(arm(recipes=[{"protein": "x", "ingredients": ["a.b"]}])))


def test_hash_ignores_volatile_and_order():
    a = manifest_hash(arm(announced_at="2026-09-03T10:00:00Z", instance="x"))
    b = manifest_hash(arm())
    assert a == b
    assert manifest_hash(arm(version="0.2.0")) != b


def test_announce_registered_then_idempotent_then_updated():
    c = Clock(); r = Registry(clock=c)
    assert events(r.announce(arm())) == ["registered"]
    assert r.services["mln-presence"].status == DECLARED
    c.t += 10
    assert events(r.announce(arm())) == []          # identical -> last_seen only
    assert r.services["mln-presence"].last_seen == c.t
    assert events(r.announce(arm(version="0.2.0"))) == ["updated"]


def test_rejected_manifest_not_registered():
    r = Registry(clock=Clock())
    evs = r.announce({"service_id": "mln-x", "role": "nope"})
    assert events(evs) == ["rejected"] and "mln-x" not in r.services


def test_presence_transitions_via_sys_id():
    c = Clock(); r = Registry(clock=c)
    r.announce(arm())
    assert events(r.presence("presence", True)) == ["active"]          # sys_id
    assert r.services["mln-presence"].status == ACTIVE
    assert events(r.presence("presence", True)) == []                  # already active
    assert events(r.presence("mln-presence", False)) == ["absent"]     # service_id
    assert r.services["mln-presence"].status == ABSENT
    assert events(r.presence("presence", True)) == ["active"]


def test_online_before_manifest_is_pending_then_active_on_announce():
    r = Registry(clock=Clock())
    assert events(r.presence("presence", True)) == ["unknown_service"]
    assert "presence" in r.pending_online
    assert events(r.announce(arm())) == ["registered", "active"]
    assert r.services["mln-presence"].status == ACTIVE and not r.pending_online


def test_declare_from_disk_then_announce_overrides():
    c = Clock(); r = Registry(clock=c)
    assert events(r.declare(arm(version="0.0.9"), "services/presence/kanaloa.yml")) == ["registered"]
    e = r.services["mln-presence"]
    assert e.status == DECLARED and e.declared_path.endswith("kanaloa.yml")
    assert events(r.declare(arm(version="0.1.0"), e.declared_path)) == ["updated"]   # never seen alive: the disk wins
    r.presence("presence", True)
    # active through its health signal alone, never announced: the disk still wins
    assert events(r.declare(arm(version="0.1.1"), e.declared_path)) == ["updated"]
    assert e.status == ACTIVE and e.manifest["version"] == "0.1.1"
    r.announce(arm(version="0.2.0"))
    assert events(r.declare(arm(version="0.0.1"), e.declared_path)) == []          # announced: the announce wins
    assert e.manifest["version"] == "0.2.0"


def test_declared_on_disk_never_expires_until_file_gone():
    c = Clock(); r = Registry(clock=c)
    path = "services/netstats/kanaloa.yml"
    r.declare(arm("mln-netstats", role="sensor", domain="net", owns=[], consumes=[]), path)
    day = 86400.0
    for _ in range(30):                       # 30 days of daily scans: the file is still there
        c.t += day
        r.declare(arm("mln-netstats", role="sensor", domain="net", owns=[], consumes=[]), path)
        assert events(r.lifecycle(14, 30)) == []
    assert r.services["mln-netstats"].status == DECLARED
    c.t += 13 * day                           # file gone for 13 days: not yet
    assert events(r.lifecycle(14, 30)) == []
    c.t += 2 * day                            # 15 days without seeing it: expired
    assert events(r.lifecycle(14, 30)) == ["expired"]
    assert r.services["mln-netstats"].status == EXPIRED


def test_snapshot_shape_and_expired_hidden():
    c = Clock(); r = Registry(clock=c)
    r.announce(arm()); r.presence("presence", True)
    r.announce(arm("mln-intent", role="consumer", domain="intent", owns=[], produces=[],
                   consumes=[{"type": "presence.estimate", "schema_version": 1}]))
    snap = r.snapshot("0.1.0", "test")
    assert set(snap["services"]) == {"mln-presence", "mln-intent"}
    assert snap["types"]["presence.estimate"]["producers"][0]["service_id"] == "mln-presence"
    assert snap["types"]["presence.estimate"]["consumers"][0]["service_id"] == "mln-intent"
    assert snap["counts"]["active"] == 1
    r.services["mln-intent"].status = EXPIRED
    assert "mln-intent" not in r.snapshot("0.1.0", "test")["services"]


def test_rows_roundtrip_and_snapshot_bootstrap():
    c = Clock(); r = Registry(clock=c)
    r.announce(arm()); r.presence("presence", True)
    rows = [e.row() for e in r.services.values()]
    r2 = Registry(clock=c)
    assert r2.load_rows(rows) == 1 and r2.services["mln-presence"].status == ACTIVE
    snap = r.snapshot("0.1.0", "p")
    r3 = Registry(clock=c)
    assert r3.load_snapshot(snap) == 1 and r3.services["mln-presence"].manifest_hash == r.services["mln-presence"].manifest_hash


# ── visible rejections ─────────────────────────────────────────────────────────

def test_disk_rejection_kept_said_once_and_lifted_on_fix():
    r = Registry(Clock())
    p = "services/x/kanaloa.yml"
    bad = arm("mln-x", role="producer")
    assert events(r.declare(bad, p)) == ["rejected"]
    assert events(r.declare(bad, p)) == []          # same fault at the next scan: silence
    snap = r.snapshot("0", "t")
    assert snap["counts"]["rejected"] == 1
    assert snap["rejected"][0]["declared_path"] == p and snap["rejected"][0]["service_id"] == "mln-x"
    assert "invalid role" in snap["rejected"][0]["errors"][0]
    # the fault changes -> said again
    assert events(r.declare(arm("mln-x", role="producer", cadence="periodic"), p)) == ["rejected"]
    # fixed -> accepted, registered, no rejection left
    assert events(r.declare(arm("mln-x"), p)) == ["accepted", "registered"]
    assert r.snapshot("0", "t")["rejected"] == [] and "mln-x" in r.services


def test_rejection_forgotten_when_file_disappears():
    r = Registry(Clock())
    r.declare({"service": "free-form", "role": "capability"}, "a/kanaloa.yml")
    r.declare(arm("mln-y", role="x"), "b/kanaloa.yml")
    assert len(r.rejected) == 2
    assert r.prune_rejected(["b/kanaloa.yml"]) is True
    assert list(r.rejected) == ["b/kanaloa.yml"]
    assert r.prune_rejected(["b/kanaloa.yml"]) is False


def test_sys_id_with_underscore_accepted():
    m = arm("robot-bridge", sys_id="robot_bridge")
    assert validate(m) == []
    r = Registry(Clock())
    r.declare(m, "c/kanaloa.yml")
    assert events(r.presence("robot_bridge", True)) == ["active"]
    assert "invalid sys_id" in validate(arm("mln-z", sys_id="Not Good"))[0]


# ── scan + store (no database needed) ──────────────────────────────────────────

def test_read_declared_uses_index_for_origin_path(tmp_path):
    (tmp_path / "presence.yml").write_text("service_id: mln-presence\nrole: arm\ndomain: presence\nversion: 1\n")
    (tmp_path / "broken.yml").write_text("service_id: [unclosed\n")
    (tmp_path / "index.json").write_text('{"presence.yml": "services/presence/kanaloa.yml"}')
    found = read_declared(str(tmp_path))
    assert [(m["service_id"], p) for m, p in found] == [("mln-presence", "services/presence/kanaloa.yml")]
    assert read_declared(str(tmp_path / "missing")) == []


def test_store_degrades_to_memory():
    assert isinstance(make_store("", 3306, "u", "p", "db"), NullStore)
    s = make_store("db.invalid", 1, "u", None, "db")         # host but no password: disabled, no connection attempt
    assert isinstance(s, MySQLStore) and s.enabled is False and s.load() == [] and s.upsert({}) is False
