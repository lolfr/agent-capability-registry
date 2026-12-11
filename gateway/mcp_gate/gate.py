"""gate.py — mcp-gate: a single OAuth 2.1 front door for private MCP servers.

Why: remote MCP connectors of a hosted assistant (here: Claude on iPhone, iPad and the
web) are called from the vendor's cloud, never from the user's device. They therefore need
a public HTTPS URL and OAuth — while the MCP servers of a homelab typically have no
authentication at all. Rather than bolting auth onto each of them, one gate:

  https://mcp.example.com/<server>/mcp   -> one connector per server

- Minimal OAuth 2.1 authorization server: RFC 8414 and RFC 9728 metadata, dynamic client
  registration (RFC 7591) restricted to the client's known callbacks, mandatory PKCE S256,
  opaque tokens (stored as hashes), rotating refresh tokens, RFC 7009 revocation.
- Consent is given with the PASSKEY of an existing SSO: `/authorize` sits behind the
  reverse proxy's `sso` middleware, AND the gate re-verifies the session cookie itself
  against the SSO's forward-auth endpoint (an `X-Auth-User` header can be forged by any
  neighbouring container; a signed cookie cannot). Only `owner` (servers.yml) may accept.
- MCP proxy (Streamable HTTP) to the upstream, with a per-server tool ALLOW-LIST.

No published port: the reverse proxy reaches it by container name. No secret: nothing is
signed, tokens are random values checked against the database. Fail-closed throughout:
unknown server -> 404, no/invalid token -> 401, token for another server -> 403, tool not
in the allow-list -> JSON-RPC error without the upstream ever seeing the call.
"""
from __future__ import annotations

import base64
import hashlib
import html
import json
import logging
import os
import time
from urllib.parse import urlencode

import httpx
import yaml
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import (HTMLResponse, JSONResponse, RedirectResponse, Response,
                                 StreamingResponse)
from starlette.routing import Route

from .store import Store

log = logging.getLogger("mcp-gate")

CONFIG_PATH = os.getenv("GATE_CONFIG", "/app/servers.yml")
DB_PATH = os.getenv("GATE_DB", "/data/gate.db")
# Forward-auth endpoint of the SSO (Traefik forwardAuth contract): 200 + X-Auth-User for a
# valid session cookie, 3xx to the login page otherwise.
SSO_VERIFY_URL = os.getenv("SSO_VERIFY_URL", "http://sso:8080/forward-auth")
SSO_COOKIE = os.getenv("SSO_COOKIE", "sso_session")
STATIC_CLIENT_ID = os.getenv("GATE_STATIC_CLIENT_ID", "")   # optional "bring your own client" mode
UPSTREAM_TIMEOUT_S = float(os.getenv("GATE_UPSTREAM_TIMEOUT_S", "230"))  # below the client's 240 s limit
MAX_BODY = 1_000_000

PROBLEM = "application/problem+json"
ERR = os.getenv("ERROR_TYPE_BASE", "https://example.com/errors/")


# ── configuration ────────────────────────────────────────────────────────────
def load_config(path: str = CONFIG_PATH) -> dict:
    with open(path, encoding="utf-8") as fh:
        cfg = yaml.safe_load(fh)
    if not cfg.get("owner") or not cfg.get("public_base") or not cfg.get("redirect_uris"):
        raise ValueError("servers.yml: owner, public_base and redirect_uris are mandatory")
    cfg["public_base"] = cfg["public_base"].rstrip("/")
    for name, s in (cfg.get("servers") or {}).items():
        if not s.get("upstream") or not isinstance(s.get("tools"), list):
            raise ValueError(f"servers.yml: {name} has no upstream or no tool list")
        s.setdefault("enabled", False)          # closed unless explicitly opened
        s.setdefault("title", name)
    return cfg


def problem(status: int, kind: str, title: str, detail: str = "", headers=None) -> Response:
    """RFC 9457 problem+json body for every non-OAuth error."""
    body = {"type": ERR + kind, "title": title, "status": status}
    if detail:
        body["detail"] = detail
    return JSONResponse(body, status_code=status, media_type=PROBLEM, headers=headers)


def oauth_error(error: str, desc: str, status: int = 400) -> Response:
    """OAuth endpoints speak RFC 6749 §5.2, not problem+json: that is what OAuth clients read."""
    return JSONResponse({"error": error, "error_description": desc}, status_code=status,
                        headers={"Cache-Control": "no-store"})


def audit(**kw) -> None:
    """One JSON line per call: server, method, tool, status, duration. NEVER the arguments
    nor the responses (they carry personal content)."""
    print(json.dumps({"ts": int(time.time()), **kw}, ensure_ascii=False), flush=True)


class Gate:
    def __init__(self, cfg: dict, store: Store, http: httpx.AsyncClient | None = None,
                 sso: httpx.AsyncClient | None = None):
        self.cfg = cfg
        self.base = cfg["public_base"]
        self.store = store
        self.http = http or httpx.AsyncClient(timeout=httpx.Timeout(UPSTREAM_TIMEOUT_S, connect=5))
        self.sso = sso or httpx.AsyncClient(timeout=5)
        self.upstream_seen: dict[str, dict] = {}
        if STATIC_CLIENT_ID:
            store.ensure_static_client(STATIC_CLIENT_ID, cfg["redirect_uris"])

    # ── helpers ─────────────────────────────────────────────────────────────
    def enabled(self) -> dict:
        return {k: v for k, v in (self.cfg.get("servers") or {}).items() if v.get("enabled")}

    def resource_url(self, name: str) -> str:
        return f"{self.base}/{name}/mcp"

    def prm_url(self, name: str) -> str:
        return f"{self.base}/.well-known/oauth-protected-resource/{name}/mcp"

    def servers_from_request(self, params) -> list[str] | None:
        """Targeted servers: `resource` (RFC 8707) first, else `scope` (mcp:<name>), else
        ALL open servers. None = request for an unknown/closed server."""
        enabled = self.enabled()
        resources = params.getlist("resource") if hasattr(params, "getlist") else []
        if resources:
            out = []
            for r in resources:
                r = r.rstrip("/")
                hit = [n for n in enabled if self.resource_url(n) == r]
                if not hit:
                    return None
                out += hit
            return sorted(set(out))
        scope = (params.get("scope") or "").split()
        wanted = [s[4:] for s in scope if s.startswith("mcp:")]
        if wanted:
            return sorted(set(wanted)) if all(w in enabled for w in wanted) else None
        return sorted(enabled)

    async def sso_user(self, request: Request) -> tuple[str | None, Response | None]:
        """Re-verify the SSO cookie against the forward-auth endpoint. Returns (user, None)
        or (None, response to send back: login redirect or refusal)."""
        cookie = request.cookies.get(SSO_COOKIE)
        if not cookie:
            return None, problem(401, "sso-missing", "Login required",
                                 "no SSO cookie: the route must go through the sso middleware")
        host = self.base.split("://", 1)[1]
        # query string INCLUDED: it carries the OAuth request to resume after login
        uri = request.url.path + (f"?{request.url.query}" if request.url.query else "")
        try:
            r = await self.sso.get(SSO_VERIFY_URL, follow_redirects=False, headers={
                "Cookie": f"{SSO_COOKIE}={cookie}", "X-Forwarded-Proto": "https",
                "X-Forwarded-Host": host, "X-Forwarded-Uri": uri,
                "Accept": "application/json"})
        except httpx.HTTPError as e:
            return None, problem(503, "sso-unreachable", "SSO unreachable", type(e).__name__)
        if r.status_code in (301, 302, 303, 307, 308):
            return None, RedirectResponse(r.headers.get("location", "/"), status_code=302)
        user = r.headers.get("x-auth-user") if r.status_code == 200 else None
        if user != self.cfg["owner"]:
            return None, problem(403, "not-owner", "Access restricted",
                                 "only the owner may authorize a connector")
        return user, None

    # ── metadata ────────────────────────────────────────────────────────────
    async def as_metadata(self, request: Request) -> Response:
        return JSONResponse({
            "issuer": self.base,
            "authorization_endpoint": f"{self.base}/authorize",
            "token_endpoint": f"{self.base}/token",
            "registration_endpoint": f"{self.base}/register",
            "revocation_endpoint": f"{self.base}/revoke",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["none"],
            "scopes_supported": [f"mcp:{n}" for n in self.enabled()],
        })

    async def prm(self, request: Request) -> Response:
        name = request.path_params.get("name")
        if name not in self.enabled():
            return problem(404, "unknown-server", "Unknown MCP server")
        return JSONResponse({
            "resource": self.resource_url(name),
            "authorization_servers": [self.base],
            "scopes_supported": [f"mcp:{name}"],
            "bearer_methods_supported": ["header"],
            "resource_name": self.cfg["servers"][name]["title"],
        })

    # ── dynamic client registration (RFC 7591) ──────────────────────────────
    async def register(self, request: Request) -> Response:
        try:
            body = await request.json()
        except (json.JSONDecodeError, UnicodeDecodeError):
            return oauth_error("invalid_client_metadata", "JSON body expected")
        uris = body.get("redirect_uris") or []
        if not uris or any(u not in self.cfg["redirect_uris"] for u in uris):
            # Only the assistant's own callbacks: a client that would send the code elsewhere
            # has nothing to do here, even with consent given by passkey.
            return oauth_error("invalid_redirect_uri", "redirect_uri not allowed")
        try:
            cid = self.store.register_client(str(body.get("client_name") or "?"), uris)
        except OverflowError:
            return oauth_error("invalid_client_metadata", "too many registered clients", 429)
        audit(evt="register", client=cid, name=str(body.get("client_name") or "?")[:60])
        return JSONResponse({
            "client_id": cid, "client_id_issued_at": int(time.time()),
            "redirect_uris": uris, "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"], "client_name": body.get("client_name"),
        }, status_code=201)

    # ── authorization ───────────────────────────────────────────────────────
    async def authorize(self, request: Request) -> Response:
        user, refusal = await self.sso_user(request)
        if refusal:
            return refusal
        if request.method == "POST":
            return await self.authorize_decision(request, user)
        q = request.query_params
        client = self.store.get_client(q.get("client_id", ""))
        redirect_uri = q.get("redirect_uri", "")
        # Until client and redirect_uri are proven, do NOT redirect there (RFC 6749 §4.1.2.1).
        if not client or redirect_uri not in client["redirect_uris"]:
            return problem(400, "invalid-client", "Unknown client or redirect_uri")
        if q.get("response_type") != "code":
            return self._redirect_error(redirect_uri, q.get("state"), "unsupported_response_type")
        if q.get("code_challenge_method") != "S256" or not q.get("code_challenge"):
            return self._redirect_error(redirect_uri, q.get("state"), "invalid_request",
                                        "PKCE S256 required")
        servers = self.servers_from_request(q)
        if not servers:
            return self._redirect_error(redirect_uri, q.get("state"), "invalid_target")
        pid = self.store.add_pending(client["client_id"], redirect_uri, q["code_challenge"],
                                     q.get("state"), servers)
        return HTMLResponse(self._consent_page(pid, client, servers),
                            headers={"Cache-Control": "no-store"})

    async def authorize_decision(self, request: Request, user: str) -> Response:
        form = await request.form()
        p = self.store.take_pending(str(form.get("pid", "")))
        if not p:
            return problem(400, "request-expired", "Request expired or already handled")
        if form.get("decision") != "accept":
            audit(evt="consent", client=p["client_id"], servers=p["servers"], ok=False)
            return self._redirect_error(p["redirect_uri"], p["state"], "access_denied")
        code = self.store.add_code(p["client_id"], p["redirect_uri"], p["code_challenge"],
                                   p["servers"], user)
        audit(evt="consent", client=p["client_id"], servers=p["servers"], ok=True)
        params = {"code": code, "iss": self.base}
        if p["state"]:
            params["state"] = p["state"]
        return RedirectResponse(f"{p['redirect_uri']}?{urlencode(params)}", status_code=302)

    def _redirect_error(self, redirect_uri, state, error, desc="") -> Response:
        params = {"error": error, "iss": self.base}
        if desc:
            params["error_description"] = desc
        if state:
            params["state"] = state
        return RedirectResponse(f"{redirect_uri}?{urlencode(params)}", status_code=302)

    def _consent_page(self, pid: str, client: dict, servers: list[str]) -> str:
        rows = "".join(
            f"<li><b>{html.escape(self.cfg['servers'][n]['title'])}</b>"
            f"<br><small>{html.escape(', '.join(self.cfg['servers'][n]['tools']))}</small></li>"
            for n in servers)
        return f"""<!doctype html><html lang=en><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">
<title>Authorize an MCP connector</title>
<body style="font-family:system-ui;max-width:32rem;margin:2rem auto;padding:0 1rem;line-height:1.4">
<h1 style="font-size:1.3rem">Authorize “{html.escape(client['name'] or '?')}”</h1>
<p>This client requests access, for 30 renewable days, to:</p><ul>{rows}</ul>
<p><small>Callback: {html.escape(client['redirect_uris'][0])}</small></p>
<form method=post action="/authorize">
<input type=hidden name=pid value="{html.escape(pid)}">
<button name=decision value=accept style="font-size:1.1rem;padding:.6rem 1.2rem">Authorize</button>
<button name=decision value=deny style="font-size:1.1rem;padding:.6rem 1.2rem;margin-left:1rem">Deny</button>
</form></body></html>"""

    # ── tokens ──────────────────────────────────────────────────────────────
    async def token(self, request: Request) -> Response:
        form = await request.form()
        grant = form.get("grant_type")
        client_id = str(form.get("client_id") or "")
        if not self.store.get_client(client_id):
            return oauth_error("invalid_client", "unknown client", 401)
        if grant == "authorization_code":
            c = self.store.take_code(str(form.get("code") or ""))
            if not c or c["client_id"] != client_id or c["redirect_uri"] != form.get("redirect_uri"):
                return oauth_error("invalid_grant", "invalid, expired or already used code")
            verifier = str(form.get("code_verifier") or "")
            digest = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=")
            if not verifier or digest.decode() != c["code_challenge"]:
                return oauth_error("invalid_grant", "wrong PKCE code_verifier")
            res = form.getlist("resource")
            if res and any(r.rstrip("/") not in [self.resource_url(n) for n in c["servers"]]
                           for r in res):
                return oauth_error("invalid_target", "resource outside the granted consent")
            tokens = self.store.issue_tokens(client_id, c["servers"], c["user"])
            audit(evt="token", client=client_id, servers=c["servers"])
        elif grant == "refresh_token":
            tokens = self.store.rotate_refresh(str(form.get("refresh_token") or ""), client_id)
            if not tokens:
                return oauth_error("invalid_grant", "invalid or revoked refresh_token")
        else:
            return oauth_error("unsupported_grant_type", str(grant))
        return JSONResponse(tokens, headers={"Cache-Control": "no-store", "Pragma": "no-cache"})

    async def revoke(self, request: Request) -> Response:
        form = await request.form()
        self.store.revoke(str(form.get("token") or ""))
        return Response(status_code=200)   # RFC 7009: 200 even for an unknown token

    # ── MCP proxy ───────────────────────────────────────────────────────────
    async def mcp(self, request: Request) -> Response:
        name = request.path_params["name"]
        srv = self.enabled().get(name)
        if not srv:
            return problem(404, "unknown-server", "Unknown or closed MCP server")
        challenge = {"WWW-Authenticate": f'Bearer resource_metadata="{self.prm_url(name)}"'}
        auth = request.headers.get("authorization", "")
        tok = self.store.check_access(auth[7:]) if auth.lower().startswith("bearer ") else None
        if not tok:
            return problem(401, "token-missing", "Token required", headers=challenge)
        if name not in tok["servers"]:
            return problem(403, "out-of-consent", "This token does not cover this server", headers={
                "WWW-Authenticate": f'Bearer error="insufficient_scope", '
                                    f'resource_metadata="{self.prm_url(name)}"'})

        body = await request.body()
        if len(body) > MAX_BODY:
            return problem(413, "too-large", "Request too large")
        rpc, tool, refusal = self._inspect(body, srv)
        if refusal is not None:
            audit(evt="call", srv=name, rpc=rpc, tool=tool, status="refused")
            return refusal

        headers = {k: v for k, v in request.headers.items()
                   if k.lower() in ("content-type", "accept", "mcp-session-id",
                                    "mcp-protocol-version", "last-event-id")}
        t0 = time.monotonic()
        try:
            req = self.http.build_request(request.method, srv["upstream"], content=body,
                                          headers=headers)
            up = await self.http.send(req, stream=True)
        except httpx.TimeoutException:
            audit(evt="call", srv=name, rpc=rpc, tool=tool, status=504)
            return problem(504, "upstream-slow", "MCP server too slow", name)
        except httpx.HTTPError as e:
            self.upstream_seen[name] = {"ok": False, "ts": int(time.time())}
            audit(evt="call", srv=name, rpc=rpc, tool=tool, status=502)
            return problem(502, "upstream-unreachable", "MCP server unreachable",
                           f"{name}: {type(e).__name__}")
        self.upstream_seen[name] = {"ok": up.status_code < 500, "ts": int(time.time())}
        out_headers = {k: v for k, v in up.headers.items()
                       if k.lower() in ("content-type", "mcp-session-id", "cache-control")}
        ms = int((time.monotonic() - t0) * 1000)
        audit(evt="call", srv=name, rpc=rpc, tool=tool, status=up.status_code, ms=ms)

        if rpc == "tools/list" and up.status_code == 200:
            raw = await up.aread()
            await up.aclose()
            return Response(self._filter_tools(raw, up.headers.get("content-type", ""), srv),
                            status_code=200, headers=out_headers)

        async def relay():
            # aiter_bytes (DECODED), not aiter_raw: httpx asks the upstream for gzip and we do
            # not relay Content-Encoding — raw compressed bytes would be unreadable.
            try:
                async for chunk in up.aiter_bytes():
                    yield chunk
            finally:
                await up.aclose()
        return StreamingResponse(relay(), status_code=up.status_code, headers=out_headers)

    def _inspect(self, body: bytes, srv: dict):
        """(method, tool, refusal|None). A `tools/call` outside the allow-list is refused
        HERE, without the upstream seeing it. A JSON-RPC batch is refused as a whole if it
        contains one."""
        if not body:
            return None, None, None
        try:
            msg = json.loads(body)
        except (json.JSONDecodeError, UnicodeDecodeError):
            return None, None, None          # the upstream will answer its own parse error
        msgs = msg if isinstance(msg, list) else [msg]
        rpc = tool = None
        denied = []
        for m in msgs:
            if not isinstance(m, dict):
                continue
            rpc = rpc or m.get("method")
            if m.get("method") == "tools/call":
                tool = (m.get("params") or {}).get("name")
                if tool not in srv["tools"]:
                    denied.append(m)
        if not denied:
            return rpc, tool, None
        errs = [{"jsonrpc": "2.0", "id": m.get("id"),
                 "error": {"code": -32601,
                           "message": f"tool not exposed by the gateway: "
                                      f"{(m.get('params') or {}).get('name')}"}}
                for m in msgs if isinstance(m, dict) and "id" in m]
        payload = errs if isinstance(msg, list) else (errs[0] if errs else {})
        return rpc, tool, JSONResponse(payload, status_code=200 if errs else 202)

    def _filter_tools(self, raw: bytes, ctype: str, srv: dict) -> bytes:
        """`tools/list` only shows allow-listed tools: a tool added upstream later stays
        invisible (and refused) until someone writes it into servers.yml."""
        allowed = set(srv["tools"])

        def filt(obj):
            if isinstance(obj, dict) and isinstance(obj.get("result"), dict) \
                    and isinstance(obj["result"].get("tools"), list):
                obj["result"]["tools"] = [t for t in obj["result"]["tools"]
                                          if t.get("name") in allowed]
            return obj

        if "text/event-stream" in ctype:
            out = []
            for line in raw.decode("utf-8").split("\n"):
                if line.startswith("data:"):
                    try:
                        line = "data: " + json.dumps(filt(json.loads(line[5:].strip())),
                                                     ensure_ascii=False)
                    except json.JSONDecodeError:
                        pass
                out.append(line)
            return "\n".join(out).encode("utf-8")
        try:
            return json.dumps(filt(json.loads(raw)), ensure_ascii=False).encode("utf-8")
        except json.JSONDecodeError:
            return raw

    # ── health ──────────────────────────────────────────────────────────────
    async def health(self, request: Request) -> Response:
        """Honest: 503 if the database can no longer be written or if no server is open.
        Upstream state is REPORTED (last call seen) without taking the gate down: one
        upstream failing does not prevent the others from serving."""
        self.store.purge()
        ok_db = self.store.health()
        enabled = sorted(self.enabled())
        ok = ok_db and bool(enabled)
        return JSONResponse({"ok": ok, "db": ok_db, "servers": enabled,
                             "upstreams": self.upstream_seen}, status_code=200 if ok else 503)


def build_app(cfg: dict | None = None, store: Store | None = None, **kw) -> Starlette:
    cfg = cfg or load_config()
    gate = Gate(cfg, store or Store(DB_PATH), **kw)
    routes = [
        Route("/health", gate.health),
        Route("/.well-known/oauth-authorization-server", gate.as_metadata),
        Route("/.well-known/openid-configuration", gate.as_metadata),
        Route("/.well-known/oauth-protected-resource/{name}/mcp", gate.prm),
        Route("/register", gate.register, methods=["POST"]),
        Route("/authorize", gate.authorize, methods=["GET", "POST"]),
        Route("/token", gate.token, methods=["POST"]),
        Route("/revoke", gate.revoke, methods=["POST"]),
        Route("/{name}/mcp", gate.mcp, methods=["GET", "POST", "DELETE"]),
    ]
    app = Starlette(routes=routes)
    app.state.gate = gate
    return app


def create_app() -> Starlette:   # uvicorn entry point (--factory)
    logging.basicConfig(level=logging.INFO)
    return build_app()
