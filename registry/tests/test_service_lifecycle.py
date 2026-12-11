from kanaloa.registry import ABSENT, ACTIVE, DECLARED, EXPIRED, Registry

DAY = 86400.0


def m(sid="mln-x"):
    return {"service_id": sid, "role": "sensor", "domain": "d", "version": "1", "priority": 4, "cadence": "batch",
            "produces": [{"type": "d.x", "level": 0, "schema_version": 1}]}


class Clock:
    def __init__(self, t=1_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


def test_declared_never_seen_expires_after_14_days():
    c = Clock(); r = Registry(clock=c)
    r.declare(m(), "x/kanaloa.yml")
    c.t += 13 * DAY
    assert r.lifecycle(14, 30) == []
    c.t += 2 * DAY
    evs = r.lifecycle(14, 30)
    assert [e["event"] for e in evs] == ["expired"] and r.services["mln-x"].status == EXPIRED
    assert "mln-x" not in r.snapshot("v", "p")["services"]


def test_active_never_expires_absent_expires_after_30_days():
    c = Clock(); r = Registry(clock=c)
    r.announce(m()); r.presence("x", True)
    c.t += 100 * DAY
    assert r.lifecycle(14, 30) == [] and r.services["mln-x"].status == ACTIVE
    r.presence("x", False)
    c.t += 29 * DAY
    assert r.lifecycle(14, 30) == [] and r.services["mln-x"].status == ABSENT
    c.t += 2 * DAY
    assert [e["event"] for e in r.lifecycle(14, 30)] == ["expired"]


def test_expired_comes_back_on_announce_and_online():
    c = Clock(); r = Registry(clock=c)
    r.declare(m(), "x/kanaloa.yml")
    c.t += 15 * DAY
    r.lifecycle(14, 30)
    assert r.services["mln-x"].status == EXPIRED
    assert [e["event"] for e in r.announce(m())] == []          # same manifest: no event, but known again
    assert r.services["mln-x"].status == DECLARED
    assert [e["event"] for e in r.presence("x", True)] == ["active"]


def test_declared_seen_once_does_not_expire_as_declared():
    c = Clock(); r = Registry(clock=c)
    r.announce(m()); r.presence("x", True); r.presence("x", False)
    c.t += 20 * DAY
    assert r.lifecycle(14, 30) == [] and r.services["mln-x"].status == ABSENT
