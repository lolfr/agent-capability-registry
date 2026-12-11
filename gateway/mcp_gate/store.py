"""store.py — OAuth state of the gate (SQLite): clients, pending requests, codes, tokens.

Nothing secret is stored in clear: codes and tokens are kept as SHA-256 hashes; the token
itself only exists on the client side. A leak of the database therefore grants no access.
The database lives in `/data/gate.db` (service volume).
"""
from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
import threading
import time

ACCESS_TTL_S = 3600            # access token: 1 h (the client refreshes on its own)
REFRESH_TTL_S = 30 * 86400     # refresh token: 30 days, ROTATING
CODE_TTL_S = 300               # authorization code: 5 min, single use
PENDING_TTL_S = 900            # request waiting for consent: 15 min
MAX_CLIENTS = 50               # dynamic registration must not fill the database

SCHEMA = """
CREATE TABLE IF NOT EXISTS clients (
  client_id TEXT PRIMARY KEY, name TEXT, redirect_uris TEXT NOT NULL,
  created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS pending (
  id TEXT PRIMARY KEY, client_id TEXT NOT NULL, redirect_uri TEXT NOT NULL,
  code_challenge TEXT NOT NULL, state TEXT, servers TEXT NOT NULL,
  expires_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS codes (
  hash TEXT PRIMARY KEY, client_id TEXT NOT NULL, redirect_uri TEXT NOT NULL,
  code_challenge TEXT NOT NULL, servers TEXT NOT NULL, user TEXT NOT NULL,
  expires_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS tokens (
  hash TEXT PRIMARY KEY, kind TEXT NOT NULL, client_id TEXT NOT NULL,
  servers TEXT NOT NULL, user TEXT NOT NULL, family TEXT NOT NULL,
  created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS tokens_family ON tokens(family);
"""


def _h(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


class Store:
    def __init__(self, path: str):
        self.path = path
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.executescript(SCHEMA)

    # ── health ───────────────────────────────────────────────────────────────
    def health(self) -> bool:
        """True if the database can be WRITTEN (not merely opened)."""
        with self._lock:
            try:
                self._conn.execute("BEGIN IMMEDIATE")
                self._conn.execute("ROLLBACK")
                return True
            except sqlite3.Error:
                return False

    def purge(self, now: int | None = None) -> None:
        now = now or int(time.time())
        with self._lock:
            self._conn.execute("DELETE FROM pending WHERE expires_at < ?", (now,))
            self._conn.execute("DELETE FROM codes WHERE expires_at < ?", (now,))
            self._conn.execute("DELETE FROM tokens WHERE expires_at < ?", (now - 86400,))

    # ── clients ─────────────────────────────────────────────────────────────
    def register_client(self, name: str, redirect_uris: list[str]) -> str:
        with self._lock:
            n = self._conn.execute("SELECT count(*) FROM clients").fetchone()[0]
            if n >= MAX_CLIENTS:
                raise OverflowError("too many registered clients")
            cid = "mcpc_" + secrets.token_urlsafe(16)
            self._conn.execute(
                "INSERT INTO clients VALUES (?,?,?,?)",
                (cid, name[:100], json.dumps(redirect_uris), int(time.time())))
            return cid

    def ensure_static_client(self, client_id: str, redirect_uris: list[str]) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO clients VALUES (?,?,?,?)",
                (client_id, "static client", json.dumps(redirect_uris), int(time.time())))

    def get_client(self, client_id: str) -> dict | None:
        with self._lock:
            r = self._conn.execute("SELECT * FROM clients WHERE client_id=?",
                                   (client_id,)).fetchone()
        if not r:
            return None
        return {"client_id": r["client_id"], "name": r["name"],
                "redirect_uris": json.loads(r["redirect_uris"])}

    # ── requests waiting for consent ───────────────────────────────────
    def add_pending(self, client_id, redirect_uri, code_challenge, state, servers) -> str:
        pid = secrets.token_urlsafe(24)
        with self._lock:
            self._conn.execute(
                "INSERT INTO pending VALUES (?,?,?,?,?,?,?)",
                (pid, client_id, redirect_uri, code_challenge, state,
                 json.dumps(servers), int(time.time()) + PENDING_TTL_S))
        return pid

    def take_pending(self, pid: str) -> dict | None:
        """Single use: the request disappears whether it is accepted or denied."""
        with self._lock:
            r = self._conn.execute("SELECT * FROM pending WHERE id=?", (pid,)).fetchone()
            self._conn.execute("DELETE FROM pending WHERE id=?", (pid,))
        if not r or r["expires_at"] < time.time():
            return None
        d = dict(r)
        d["servers"] = json.loads(d["servers"])
        return d

    # ── codes ───────────────────────────────────────────────────────────────
    def add_code(self, client_id, redirect_uri, code_challenge, servers, user) -> str:
        code = secrets.token_urlsafe(32)
        with self._lock:
            self._conn.execute(
                "INSERT INTO codes VALUES (?,?,?,?,?,?,?)",
                (_h(code), client_id, redirect_uri, code_challenge, json.dumps(servers),
                 user, int(time.time()) + CODE_TTL_S))
        return code

    def take_code(self, code: str) -> dict | None:
        with self._lock:
            r = self._conn.execute("SELECT * FROM codes WHERE hash=?", (_h(code),)).fetchone()
            self._conn.execute("DELETE FROM codes WHERE hash=?", (_h(code),))
        if not r or r["expires_at"] < time.time():
            return None
        d = dict(r)
        d["servers"] = json.loads(d["servers"])
        return d

    # ── tokens ──────────────────────────────────────────────────────────────
    def issue_tokens(self, client_id, servers, user, family: str | None = None) -> dict:
        now = int(time.time())
        family = family or secrets.token_urlsafe(12)
        access = "mcpa_" + secrets.token_urlsafe(32)
        refresh = "mcpr_" + secrets.token_urlsafe(32)
        with self._lock:
            for tok, kind, ttl in ((access, "access", ACCESS_TTL_S),
                                   (refresh, "refresh", REFRESH_TTL_S)):
                self._conn.execute(
                    "INSERT INTO tokens(hash,kind,client_id,servers,user,family,created_at,expires_at)"
                    " VALUES (?,?,?,?,?,?,?,?)",
                    (_h(tok), kind, client_id, json.dumps(servers), user, family, now, now + ttl))
        return {"access_token": access, "refresh_token": refresh,
                "token_type": "Bearer", "expires_in": ACCESS_TTL_S}

    def _get_token(self, token: str, kind: str) -> dict | None:
        with self._lock:
            r = self._conn.execute("SELECT * FROM tokens WHERE hash=? AND kind=?",
                                   (_h(token), kind)).fetchone()
        if not r:
            return None
        d = dict(r)
        d["servers"] = json.loads(d["servers"])
        return d

    def check_access(self, token: str) -> dict | None:
        t = self._get_token(token, "access")
        if not t or t["revoked"] or t["expires_at"] < time.time():
            return None
        return t

    def rotate_refresh(self, token: str, client_id: str) -> dict | None:
        """Exchange a refresh token for a new pair.

        Strict rotation: the old one is revoked. An ALREADY used token coming back is the
        sign of theft (RFC 9700 §4.14.2): the whole token family is revoked.
        """
        t = self._get_token(token, "refresh")
        if not t or t["client_id"] != client_id:
            return None
        if t["revoked"]:
            self.revoke_family(t["family"])
            return None
        if t["expires_at"] < time.time():
            return None
        with self._lock:
            self._conn.execute("UPDATE tokens SET revoked=1 WHERE hash=?", (_h(token),))
        return self.issue_tokens(client_id, t["servers"], t["user"], family=t["family"])

    def revoke(self, token: str) -> None:
        for kind in ("access", "refresh"):
            t = self._get_token(token, kind)
            if t:
                self.revoke_family(t["family"])

    def revoke_family(self, family: str) -> None:
        with self._lock:
            self._conn.execute("UPDATE tokens SET revoked=1 WHERE family=?", (family,))

    def revoke_all(self) -> int:
        with self._lock:
            cur = self._conn.execute("UPDATE tokens SET revoked=1 WHERE revoked=0")
            return cur.rowcount

    def list_tokens(self) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT t.family, t.client_id, c.name, t.servers, t.user, "
                "min(t.created_at) AS first, max(t.expires_at) AS until "
                "FROM tokens t LEFT JOIN clients c USING(client_id) "
                "WHERE t.revoked=0 AND t.expires_at > ? GROUP BY t.family",
                (int(time.time()),)).fetchall()
        return [dict(r) for r in rows]
