import copy
import json
import os

import pytest
import yaml

import kanaloa_client as kan
from fakes import PRESENCE, FakeClient


def _write(tmp_path, data):
    p = tmp_path / "kanaloa.yml"
    p.write_text(yaml.safe_dump(data, allow_unicode=True), encoding="utf-8")
    return str(p)


def test_load_manifest_ok_and_defaults(tmp_path):
    m = kan.load_manifest(_write(tmp_path, PRESENCE))
    assert m["service_id"] == "mln-presence"
    assert m["sys_id"] == "presence"                      # mln- prefix stripped
    assert m["recipes"] == [] and m["priority"] == 2 and m["cadence"] == "reactive"
    assert m["produces"][0]["level"] == 1 and m["consumes"][1]["schema_version"] == 1


def test_sys_id_default_and_override():
    assert kan.default_sys_id("lifeos-relay") == "relay"
    assert kan.default_sys_id("matterbridge") == "matterbridge"
    m = kan.validate_manifest({**PRESENCE, "sys_id": "presence_brain"})
    assert m["sys_id"] == "presence_brain"


def test_defaults_when_minimal():
    m = kan.validate_manifest({"service_id": "mln-x", "role": "sensor", "domain": "net", "version": 1})
    assert m["priority"] == 3 and m["cadence"] == "reactive" and m["version"] == "1"
    assert m["owns"] == [] and m["produces"] == [] and m["consumes"] == []


@pytest.mark.parametrize("patch,needle", [
    ({"role": "boss"}, "role"),
    ({"service_id": "Mln_Presence"}, "service_id"),
    ({"domain": "Presence Zone"}, "domain"),
    ({"produces": [{"type": "mln-presence", "level": 1}]}, "produces[0].type"),   # a service name is not a type
    ({"produces": [{"type": "presence.estimate", "level": 3}]}, "level"),
    ({"consumes": [{"type": "presence"}]}, "consumes[0].type"),                 # a single segment
    ({"recipes": [{"protein": "briefing", "ingredients": ["presence.estimate"]}]}, "central"),
    ({"priority": 9}, "priority"),
    ({"cadence": "nightly"}, "cadence"),
    ({"foo": 1}, "unknown keys"),
])
def test_validate_rejects(patch, needle):
    bad = copy.deepcopy(PRESENCE); bad.update(patch)
    with pytest.raises(kan.ManifestError) as e:
        kan.validate_manifest(bad)
    assert needle in str(e.value)


def test_recipes_allowed_for_central():
    m = kan.validate_manifest({"service_id": "mln-brain", "role": "central", "domain": "synthesis", "version": "0.1",
                               "recipes": [{"protein": "briefing_morning",
                                            "ingredients": ["presence.estimate", "sleep.night"], "window_s": 3600}]})
    assert m["recipes"][0]["protein"] == "briefing_morning"


def test_x_keys_and_announce_extras_tolerated():
    m = kan.validate_manifest({**PRESENCE, "x_note": "free", "announced_at": "2026-09-03T00:00:00Z", "instance": "abc"})
    assert m["x_note"] == "free"


def test_hash_stable_and_ignores_announce_fields():
    a = kan.validate_manifest(PRESENCE)
    b = kan.validate_manifest({**PRESENCE, "announced_at": "2026-09-03T18:00:00Z", "instance": "pid-1"})
    assert kan.manifest_hash(a) == kan.manifest_hash(b)
    c = kan.validate_manifest({**PRESENCE, "version": "0.2.0"})
    assert kan.manifest_hash(a) != kan.manifest_hash(c)
    assert len(kan.manifest_hash(a)) == 40


def test_schema_file_agrees_with_home_validation():
    """The JSON schema and the hand-written validation must say the same thing."""
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.load(open(os.path.join(os.path.dirname(__file__), "..", "schema", "kanaloa.schema.json")))
    ok = kan.validate_manifest(PRESENCE)
    jsonschema.validate(ok, schema)
    bad = copy.deepcopy(PRESENCE); bad["produces"][0]["level"] = 3
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(bad, schema)
    bad2 = copy.deepcopy(PRESENCE); bad2["recipes"] = [{"protein": "p", "ingredients": ["a.b"]}]
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(bad2, schema)
    assert kan.validate_with_schema(ok) is True


def test_example_manifests_are_valid():
    d = os.path.join(os.path.dirname(__file__), "..", "examples", "manifests")
    names = sorted(os.listdir(d))
    assert len(names) == 4
    for n in names:
        kan.load_manifest(os.path.join(d, n))


def test_announce_payload():
    c = FakeClient()
    m = kan.validate_manifest(PRESENCE)
    assert kan.announce(c, m, host="host-a", instance="ctr-1") is True
    topic, body, qos, retain = c.published[-1]
    assert topic == "lifeos/kanaloa/announce" and qos == 1 and retain is False
    assert body["service_id"] == "mln-presence" and body["host"] == "host-a" and body["instance"] == "ctr-1"
    assert body["announced_at"].endswith("Z")
    assert kan.manifest_hash(body) == kan.manifest_hash(m)     # enrichment does not change the hash


def test_announce_failure_is_soft():
    c = FakeClient(rc=4)
    assert kan.announce(c, kan.validate_manifest(PRESENCE)) is False
