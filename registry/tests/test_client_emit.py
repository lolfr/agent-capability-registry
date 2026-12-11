import io
import json
import urllib.error

import kanaloa_client as kan


class _Resp(io.BytesIO):
    def __enter__(self): return self
    def __exit__(self, *a): return False


def test_emit_atom_posts_level_and_lineage(monkeypatch):
    captured = {}
    def fake_urlopen(req, timeout=None):
        captured["url"] = req.full_url; captured["body"] = json.loads(req.data.decode("utf-8"))
        captured["timeout"] = timeout; captured["ct"] = req.get_header("Content-type")
        return _Resp(json.dumps({"atom_id": 42, "was_insert": True}).encode())
    monkeypatch.setattr(kan.urllib.request, "urlopen", fake_urlopen)
    out = kan.emit_atom("presence", "presence_estimate", {"zone": "office"}, level=1, lineage=[10, 11],
                        atom_type="presence.estimate", owner="resident", dedup_key="presence:2026-09-03T18:00",
                        occurred_at=1788440000, ingest_url="http://ingest/api/ingest", timeout=3)
    assert out == {"atom_id": 42, "was_insert": True}
    b = captured["body"]
    assert captured["url"] == "http://ingest/api/ingest" and captured["timeout"] == 3 and captured["ct"] == "application/json"
    assert b["source"] == "presence" and b["kind"] == "presence_estimate" and b["owner"] == "resident"
    assert b["context"] == {"level": 1, "lineage": [10, 11], "atom_type": "presence.estimate"}
    assert b["occurred_at"] == "2026-09-03T12:53:20Z" and b["dedup_key"] == "presence:2026-09-03T18:00"


def test_emit_atom_level_out_of_range_falls_back_to_0(monkeypatch):
    captured = {}
    monkeypatch.setattr(kan.urllib.request, "urlopen",
                        lambda req, timeout=None: (captured.update(body=json.loads(req.data)) or _Resp(b"{}")))
    assert kan.emit_atom("s", "k", {}, level=7, ingest_url="http://ingest/x") == {}
    assert captured["body"]["context"]["level"] == 0 and captured["body"]["context"]["lineage"] == []


def test_emit_atom_failure_returns_none(monkeypatch, caplog):
    def boom(req, timeout=None):
        raise urllib.error.HTTPError(req.full_url, 500, "boom", {}, None)
    monkeypatch.setattr(kan.urllib.request, "urlopen", boom)
    assert kan.emit_atom("s", "k", {"a": 1}, ingest_url="http://ingest/x") is None
    assert "HTTP 500" in caplog.text
    monkeypatch.setattr(kan.urllib.request, "urlopen", lambda req, timeout=None: (_ for _ in ()).throw(OSError("down")))
    assert kan.emit_atom("s", "k", {"a": 1}, ingest_url="http://ingest/x") is None


def test_emit_atom_without_url_is_a_soft_noop(monkeypatch, caplog):
    monkeypatch.setattr(kan, "DEFAULT_INGEST_URL", "")
    monkeypatch.setattr(kan.urllib.request, "urlopen", lambda *a, **k: (_ for _ in ()).throw(AssertionError("no call")))
    assert kan.emit_atom("s", "k", {}) is None
    assert "no ingest URL" in caplog.text
