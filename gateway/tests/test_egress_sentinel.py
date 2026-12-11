"""Tests of tools/egress_sentinel.py. No network: the vendor page is simulated, sending is dry-run.
All addresses are documentation ranges (RFC 5737 / RFC 3849)."""
import importlib.util
import json
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("egress_sentinel", ROOT / "tools" / "egress_sentinel.py")
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)

PAGE = """<table><tr><td>Outbound</td><td>198.51.100.0/24</td></tr>
<tr><td>203.0.113.0/24</td></tr><tr><td>Inbound 192.0.2.128/25
2001:db8:a::/48</td></tr><tr><td>Phased out 192.0.2.10/32 192.0.2.11/32</td></tr></table>"""


def line(router, status, path, ip, t):
    iso = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + ".123456789Z"
    return json.dumps({"RouterName": router, "DownstreamStatus": status, "RequestPath": path,
                       "ClientHost": ip, "StartUTC": iso})


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(S, "STATE", tmp_path / "state.json")
    monkeypatch.setattr(S, "PROXY_CONFIG", ROOT / "deploy" / "traefik-mcp.example.yml")
    monkeypatch.setattr(S, "REFERENCE", ROOT / "deploy" / "egress-reference.example.json")
    sent = []
    monkeypatch.setattr(S, "send", lambda title, text, dry: sent.append((title, text)))
    return tmp_path, sent


def test_only_recent_mcp_refusals(env):
    now = time.time()
    lines = [
        line("mcp-api@file", 403, "/notes/mcp", "198.51.100.1", now - 60),
        line("mcp-api@file", 403, "/.well-known/oauth-protected-resource/notes/mcp", "198.51.100.2", now - 120),
        line("mcp-api@file", 403, "/token", "198.51.100.1", now - 30),
        line("mcp-api@file", 403, "/wp-login.php", "192.0.2.200", now - 10),      # scanner: ignored
        line("mcp-api@file", 403, "/notes/mcp", "198.51.100.9", now - 3600),     # too old
        line("mcp-api@file", 200, "/notes/mcp", "203.0.113.1", now - 10),        # accepted
        line("mcp-authorize@file", 403, "/authorize", "192.0.2.201", now - 10),  # other router
    ]
    r = S.recent_refusals(lines, now)
    assert [x["path"] for x in r] == ["/notes/mcp",
                                      "/.well-known/oauth-protected-resource/notes/mcp", "/token"]


def test_refusal_mode_alerts_then_holds_back(env, monkeypatch):
    tmp, sent = env
    now = time.time()
    log = tmp / "access.json"
    log.write_text("\n".join(line("mcp-api@file", 403, "/wiki/mcp", "198.51.100.1", now - i)
                             for i in (5, 50, 90)) + "\n")
    monkeypatch.setattr(S, "ACCESS_LOG", log)
    state = {}
    assert S.mode_refusals(state, False, now) == 1
    assert len(sent) == 1 and "198.51.100.1" in sent[0][1] and "/wiki/mcp" in sent[0][1]
    S.mode_refusals(state, False, now + 60)            # same failure one minute later: held back
    assert len(sent) == 1
    S.mode_refusals(state, False, now + S.COOLDOWN_S + 1)
    # (the log has "aged": nothing left in the window, so still no second send)
    assert len(sent) == 1


def test_a_single_refusal_is_not_enough(env, monkeypatch):
    tmp, sent = env
    now = time.time()
    log = tmp / "access.json"
    log.write_text(line("mcp-api@file", 403, "/notes/mcp", "192.0.2.99", now - 5) + "\n")
    monkeypatch.setattr(S, "ACCESS_LOG", log)
    assert S.mode_refusals({}, False, now) == 0 and sent == []


def test_ranges_identical_to_reference(env):
    _, sent = env
    assert S.extract_ranges(PAGE) == S.load_reference()
    assert S.mode_ranges({}, False, time.time(), page=PAGE) == 0
    assert sent == []


def test_proxy_config_consistent_with_reference(env):
    # what the proxy config allows in non-local IPv4 = the two EGRESS ranges of the reference
    assert S.proxy_config_ranges(S.PROXY_CONFIG) == {"198.51.100.0/24", "203.0.113.0/24"}


def test_new_range_alerts_once(env):
    _, sent = env
    page = PAGE.replace("203.0.113.0/24", "203.0.113.0/24 192.0.2.64/26")
    state = {}
    assert S.mode_ranges(state, False, time.time(), page=page) == 1
    assert "192.0.2.64/26" in sent[0][1]
    S.mode_ranges(state, False, time.time(), page=page)
    assert len(sent) == 1                       # same change: no duplicate


def test_egress_range_removed(env):
    _, sent = env
    page = PAGE.replace("203.0.113.0/24", "")
    S.mode_ranges({}, False, time.time(), page=page)
    assert "Gone: 203.0.113.0/24" in sent[0][1]
    assert "no longer published: 203.0.113.0/24" in sent[0][1]


def test_unreachable_page_alerts_on_third_day(env, monkeypatch):
    _, sent = env

    def boom(*a, **k):
        raise OSError("network")
    monkeypatch.setattr(S.urllib.request, "urlopen", boom)
    state = {}
    for day in range(2):
        assert S.mode_ranges(state, False, time.time() + day * 86400) == 2
    assert sent == []
    S.mode_ranges(state, False, time.time() + 3 * 86400)
    assert len(sent) == 1 and "3 days" in sent[0][1]


def test_page_without_ranges(env):
    _, sent = env
    S.mode_ranges({}, False, time.time(), page="<html>new layout</html>")
    assert "no ip range" in sent[0][0].lower()
