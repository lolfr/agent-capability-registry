"""mcp-gate test suite — no network: SSO and upstreams are simulated (httpx.MockTransport)."""
import base64
import hashlib
import json
import secrets
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
from starlette.testclient import TestClient

from mcp_gate.gate import SSO_COOKIE, build_app
from mcp_gate.store import Store

BASE = "https://mcp.example.com"
CB = "https://claude.ai/api/mcp/auth_callback"

CFG = {
    "public_base": BASE, "owner": "owner", "redirect_uris": [CB],
    "servers": {
        "wiki": {"enabled": True, "title": "Wiki", "upstream": "http://wiki/mcp",
                  "tools": ["wiki_search", "wiki_get"]},
        "notes": {"enabled": True, "title": "Notes", "upstream": "http://notes/mcp",
                  "tools": ["notes_search"]},
        "mail": {"enabled": False, "title": "Mail", "upstream": "http://mail/mcp",
                 "tools": ["mail_search"]},
    },
}


def sso_handler(request: httpx.Request):
    cookie = request.headers.get("cookie", "")
    SSO_URIS.append(request.headers.get("x-forwarded-uri"))
    if f"{SSO_COOKIE}=ok-owner" in cookie:
        return httpx.Response(200, headers={"X-Auth-User": "owner"})
    if f"{SSO_COOKIE}=ok-guest" in cookie:
        return httpx.Response(200, headers={"X-Auth-User": "guest"})
    return httpx.Response(302, headers={"Location": "https://auth.example/login?rd=x"})


SEEN = []
SSO_URIS = []


def upstream_handler(request: httpx.Request):
    SEEN.append(request)
    msg = json.loads(request.content or b"{}")
    if msg.get("method") == "tools/list":
        tools = [{"name": n} for n in ("wiki_search", "wiki_get", "wiki_create", "wiki_update")]
        payload = {"jsonrpc": "2.0", "id": msg["id"], "result": {"tools": tools}}
        if "sse" in str(request.url):
            return httpx.Response(200, headers={"content-type": "text/event-stream"},
                                  content=f"event: message\ndata: {json.dumps(payload)}\n\n")
        return httpx.Response(200, json=payload)
    return httpx.Response(200, json={"jsonrpc": "2.0", "id": msg.get("id"),
                                     "result": {"content": [{"type": "text", "text": "ok"}]}})


@pytest.fixture
def client(tmp_path):
    SEEN.clear()
    app = build_app(CFG, Store(str(tmp_path / "g.db")),
                    http=httpx.AsyncClient(transport=httpx.MockTransport(upstream_handler)),
                    sso=httpx.AsyncClient(transport=httpx.MockTransport(sso_handler)))
    with TestClient(app, base_url=BASE) as c:
        yield c


def pkce():
    v = secrets.token_urlsafe(48)
    ch = base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).rstrip(b"=").decode()
    return v, ch


def register(c):
    r = c.post("/register", json={"client_name": "Claude", "redirect_uris": [CB]})
    assert r.status_code == 201
    return r.json()["client_id"]


def get_tokens(c, server="wiki", cookie="ok-owner"):
    cid = register(c)
    v, ch = pkce()
    c.cookies.set(SSO_COOKIE, cookie)
    r = c.get("/authorize", params={
        "response_type": "code", "client_id": cid, "redirect_uri": CB, "state": "s1",
        "code_challenge": ch, "code_challenge_method": "S256",
        "resource": f"{BASE}/{server}/mcp"})
    assert r.status_code == 200, r.text
    pid = r.text.split('name=pid value="')[1].split('"')[0]
    r = c.post("/authorize", data={"pid": pid, "decision": "accept"}, follow_redirects=False)
    assert r.status_code == 302
    q = parse_qs(urlparse(r.headers["location"]).query)
    assert q["state"] == ["s1"] and q["iss"] == [BASE]
    c.cookies.clear()
    r = c.post("/token", data={"grant_type": "authorization_code", "code": q["code"][0],
                               "client_id": cid, "redirect_uri": CB, "code_verifier": v,
                               "resource": f"{BASE}/{server}/mcp"})
    assert r.status_code == 200, r.text
    return cid, r.json()


def rpc(c, tok, method, server="wiki", params=None, path=None):
    return c.post(path or f"/{server}/mcp",
                  headers={"Authorization": f"Bearer {tok}",
                           "Accept": "application/json, text/event-stream"},
                  json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}})


# ── metadata ─────────────────────────────────────────────────────────────
def test_metadata(client):
    m = client.get("/.well-known/oauth-authorization-server").json()
    assert m["issuer"] == BASE and m["code_challenge_methods_supported"] == ["S256"]
    p = client.get("/.well-known/oauth-protected-resource/wiki/mcp").json()
    assert p["resource"] == f"{BASE}/wiki/mcp" and p["authorization_servers"] == [BASE]
    assert client.get("/.well-known/oauth-protected-resource/mail/mcp").status_code == 404


def test_401_carries_discovery(client):
    r = client.post("/wiki/mcp", json={})
    assert r.status_code == 401
    assert f'resource_metadata="{BASE}/.well-known/oauth-protected-resource/wiki/mcp"' \
        in r.headers["www-authenticate"]
    assert r.headers["content-type"].startswith("application/problem+json")


def test_closed_server_404_without_touching_upstream(client):
    assert client.post("/mail/mcp", json={}).status_code == 404
    assert client.post("/unknown/mcp", json={}).status_code == 404
    assert SEEN == []


# ── registration / authorization ───────────────────────────────────────────
def test_register_refuses_another_callback(client):
    r = client.post("/register", json={"redirect_uris": ["https://evil.example/cb"]})
    assert r.status_code == 400 and r.json()["error"] == "invalid_redirect_uri"


def test_authorize_without_cookie_or_other_account(client):
    cid = register(client)
    _, ch = pkce()
    params = {"response_type": "code", "client_id": cid, "redirect_uri": CB,
              "code_challenge": ch, "code_challenge_method": "S256"}
    assert client.get("/authorize", params=params).status_code == 401
    client.cookies.set(SSO_COOKIE, "forged")
    r = client.get("/authorize", params=params, follow_redirects=False)
    assert r.status_code == 302 and "auth.example/login" in r.headers["location"]
    # the return after login must carry the whole OAuth request
    assert SSO_URIS[-1].startswith("/authorize?") and "code_challenge=" in SSO_URIS[-1]
    client.cookies.set(SSO_COOKIE, "ok-guest")        # SSO guest: not the owner
    assert client.get("/authorize", params=params).status_code == 403
    # A forged X-Auth-User does not help: only the re-verified cookie counts.
    client.cookies.clear()
    r = client.get("/authorize", params=params, headers={"X-Auth-User": "owner"})
    assert r.status_code == 401


def test_authorize_requires_pkce_s256(client):
    cid = register(client)
    client.cookies.set(SSO_COOKIE, "ok-owner")
    r = client.get("/authorize", follow_redirects=False, params={
        "response_type": "code", "client_id": cid, "redirect_uri": CB,
        "code_challenge": "x", "code_challenge_method": "plain", "state": "z"})
    assert r.status_code == 302
    q = parse_qs(urlparse(r.headers["location"]).query)
    assert q["error"] == ["invalid_request"] and q["state"] == ["z"]


def test_authorize_never_redirects_to_unknown_callback(client):
    cid = register(client)
    client.cookies.set(SSO_COOKIE, "ok-owner")
    r = client.get("/authorize", follow_redirects=False, params={
        "response_type": "code", "client_id": cid, "redirect_uri": "https://evil.example/cb",
        "code_challenge": "x", "code_challenge_method": "S256"})
    assert r.status_code == 400


def test_deny_returns_access_denied(client):
    cid = register(client)
    _, ch = pkce()
    client.cookies.set(SSO_COOKIE, "ok-owner")
    r = client.get("/authorize", params={
        "response_type": "code", "client_id": cid, "redirect_uri": CB,
        "code_challenge": ch, "code_challenge_method": "S256"})
    pid = r.text.split('name=pid value="')[1].split('"')[0]
    r = client.post("/authorize", data={"pid": pid, "decision": "deny"}, follow_redirects=False)
    assert parse_qs(urlparse(r.headers["location"]).query)["error"] == ["access_denied"]
    # the request is consumed: no second chance
    r = client.post("/authorize", data={"pid": pid, "decision": "accept"}, follow_redirects=False)
    assert r.status_code == 400


# ── tokens ──────────────────────────────────────────────────────────────────
def test_single_use_code_and_pkce(client):
    cid = register(client)
    v, ch = pkce()
    client.cookies.set(SSO_COOKIE, "ok-owner")
    r = client.get("/authorize", params={
        "response_type": "code", "client_id": cid, "redirect_uri": CB,
        "code_challenge": ch, "code_challenge_method": "S256"})
    pid = r.text.split('name=pid value="')[1].split('"')[0]
    r = client.post("/authorize", data={"pid": pid, "decision": "accept"}, follow_redirects=False)
    code = parse_qs(urlparse(r.headers["location"]).query)["code"][0]
    bad = client.post("/token", data={"grant_type": "authorization_code", "code": code,
                                      "client_id": cid, "redirect_uri": CB,
                                      "code_verifier": "wrong"})
    assert bad.status_code == 400 and bad.json()["error"] == "invalid_grant"
    # the code was consumed by the failed attempt: even the right verifier fails afterwards
    again = client.post("/token", data={"grant_type": "authorization_code", "code": code,
                                        "client_id": cid, "redirect_uri": CB,
                                        "code_verifier": v})
    assert again.status_code == 400


def test_rotation_and_replay_detection(client):
    cid, t = get_tokens(client)
    r = client.post("/token", data={"grant_type": "refresh_token",
                                    "refresh_token": t["refresh_token"], "client_id": cid})
    assert r.status_code == 200
    t2 = r.json()
    assert rpc(client, t2["access_token"], "ping").status_code == 200
    # replay of the OLD refresh token -> the whole family falls, new token included
    r = client.post("/token", data={"grant_type": "refresh_token",
                                    "refresh_token": t["refresh_token"], "client_id": cid})
    assert r.status_code == 400
    assert rpc(client, t2["access_token"], "ping").status_code == 401


def test_revocation(client):
    _, t = get_tokens(client)
    client.post("/revoke", data={"token": t["access_token"]})
    assert rpc(client, t["access_token"], "ping").status_code == 401


def test_token_bound_to_server(client):
    _, t = get_tokens(client, server="wiki")
    r = rpc(client, t["access_token"], "ping", server="notes")
    assert r.status_code == 403 and "insufficient_scope" in r.headers["www-authenticate"]


# ── proxy and allow-list ──────────────────────────────────────────────────
def test_allowed_call_goes_through(client):
    _, t = get_tokens(client)
    r = rpc(client, t["access_token"], "tools/call", params={"name": "wiki_search", "arguments": {}})
    assert r.status_code == 200 and r.json()["result"]["content"][0]["text"] == "ok"
    assert "authorization" not in {k.lower() for k in SEEN[-1].headers}   # the token stays here


def test_tool_outside_list_refused_before_upstream(client):
    _, t = get_tokens(client)
    SEEN.clear()
    r = rpc(client, t["access_token"], "tools/call", params={"name": "wiki_create", "arguments": {}})
    assert r.status_code == 200 and r.json()["error"]["code"] == -32601
    assert SEEN == []


def test_jsonrpc_batch_containing_forbidden_tool(client):
    _, t = get_tokens(client)
    SEEN.clear()
    r = client.post("/wiki/mcp", headers={"Authorization": f"Bearer {t['access_token']}"},
                    json=[{"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                           "params": {"name": "wiki_search"}},
                          {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                           "params": {"name": "wiki_update"}}])
    assert SEEN == [] and isinstance(r.json(), list)


def test_tools_list_filtered_json_and_sse(client):
    _, t = get_tokens(client)
    names = [x["name"] for x in rpc(client, t["access_token"], "tools/list").json()["result"]["tools"]]
    assert names == ["wiki_search", "wiki_get"]
    client.app.state.gate.cfg["servers"]["wiki"]["upstream"] = "http://wiki/sse-mcp"
    r = rpc(client, t["access_token"], "tools/list")
    data = [l for l in r.text.split("\n") if l.startswith("data:")][0]
    assert [x["name"] for x in json.loads(data[5:])["result"]["tools"]] == ["wiki_search", "wiki_get"]


def test_health(client):
    h = client.get("/health").json()
    assert h["ok"] and h["servers"] == ["notes", "wiki"]


# ── configuration ───────────────────────────────────────────────────────────
def test_example_config_loads_and_servers_default_closed(tmp_path):
    import os
    import yaml
    from mcp_gate.gate import load_config
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    cfg = load_config(os.path.join(here, "servers.example.yml"))
    assert cfg["servers"]["mail-search"]["enabled"] is False
    raw = {"public_base": "https://x/", "owner": "o", "redirect_uris": ["https://cb"],
           "servers": {"a": {"upstream": "http://a/mcp", "tools": []}}}
    p = tmp_path / "s.yml"
    p.write_text(yaml.safe_dump(raw))
    cfg = load_config(str(p))
    assert cfg["public_base"] == "https://x" and cfg["servers"]["a"]["enabled"] is False   # closed by default
    for missing in ("owner", "public_base", "redirect_uris"):
        bad = {k: v for k, v in raw.items() if k != missing}
        p.write_text(yaml.safe_dump(bad))
        with pytest.raises(ValueError):
            load_config(str(p))
    p.write_text(yaml.safe_dump({**raw, "servers": {"a": {"upstream": "http://a/mcp"}}}))   # no tool list
    with pytest.raises(ValueError):
        load_config(str(p))
