#!/usr/bin/env python3
"""egress_sentinel — warns when the hosted client's MCP calls start being refused.

The only SILENT failure of the gate: the reverse proxy only accepts MCP calls from the
egress ranges published by the client vendor (see deploy/traefik-mcp.example.yml). If the
vendor changes its ranges, every call gets a 403 *in the proxy* — the gate sees nothing, no
container goes down, and the app merely says the connector does not respond.

Two modes, both meant for cron:

  --refusals (every 15 min) THE SYMPTOM: 403s from the `mcp-api` router on MCP/OAuth paths
             (`/<srv>/mcp`, `/.well-known/oauth-*`, `/token`, `/register`) in the proxy's
             JSON access log. A scanner rarely hits `/notes/mcp`; the client retries:
             threshold 2.
  --ranges   (daily) THE CAUSE, before it breaks: the vendor's official IP page compared
             with a reviewed reference snapshot. Any difference (added OR removed) alerts,
             as does a range still allowed in the proxy config but no longer published.

  --dry-run : print the alert instead of sending it.

Alerts go to a webhook (SENTINEL_WEBHOOK_URL, optional bearer token file), at most one per
reason every 6 h. An unreachable page only alerts on the 3rd day in a row (the web flakes;
that is not an outage). Without a webhook, alerts are printed.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import sys
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
ACCESS_LOG = Path(os.getenv("SENTINEL_ACCESS_LOG", "access.json"))
PROXY_CONFIG = Path(os.getenv("SENTINEL_PROXY_CONFIG", str(HERE.parent / "deploy" / "traefik-mcp.example.yml")))
MIDDLEWARE = os.getenv("SENTINEL_MIDDLEWARE", "client-egress-or-home")
ROUTER = os.getenv("SENTINEL_ROUTER", "mcp-api")
REFERENCE = Path(os.getenv("SENTINEL_REFERENCE", str(HERE.parent / "deploy" / "egress-reference.example.json")))
STATE = Path(os.getenv("SENTINEL_STATE", os.path.expanduser("~/.local/state/mcp-egress-sentinel.json")))
WEBHOOK_URL = os.getenv("SENTINEL_WEBHOOK_URL", "")
WEBHOOK_TOKEN_FILE = os.getenv("SENTINEL_WEBHOOK_TOKEN_FILE", "")
PAGE = os.getenv("SENTINEL_PAGE", "https://platform.claude.com/docs/en/api/ip-addresses")

WINDOW_S = 20 * 60          # cron runs every 15 min: slight overlap
REFUSAL_THRESHOLD = 2
COOLDOWN_S = 6 * 3600
TAIL_BYTES = 8_000_000      # the access log grows ~20 MB/day: 8 MB covers several hours
PAGE_FAILURES_BEFORE_ALERT = 3

# Ranges that are "home", never compared with the vendor page (private, loopback, CGNAT, link-local).
LOCAL_V4 = tuple(ipaddress.ip_network(n) for n in
                 ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16"))

MCP_PATH = re.compile(r"^/(?:[a-z0-9_-]+/mcp|\.well-known/oauth-(?:authorization-server|"
                      r"protected-resource)[^?]*|token|register|revoke)(?:[/?]|$)")
STATUS_403 = re.compile(r'"DownstreamStatus":\s*403\b')
CIDR = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}\b|\b[0-9a-f]{1,4}(?::[0-9a-f]{0,4})*::/\d{1,3}\b")


def load_reference(path: Path = None) -> frozenset:
    data = json.loads((path or REFERENCE).read_text())
    return frozenset(str(ipaddress.ip_network(r, strict=False)) for r in data["ranges"])


# ── state ────────────────────────────────────────────────────────────────────
def load_state() -> dict:
    try:
        return json.loads(STATE.read_text())
    except (OSError, json.JSONDecodeError):
        return {}


def save_state(state: dict) -> None:
    STATE.parent.mkdir(parents=True, exist_ok=True)
    tmp = STATE.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, indent=1, sort_keys=True))
    tmp.replace(STATE)


def send(title: str, text: str, dry_run: bool) -> None:
    if dry_run or not WEBHOOK_URL:
        print(f"[{'dry-run' if dry_run else 'no webhook'}] {title}\n{text}")
        return
    headers = {"Title": title, "Priority": "4", "Content-Type": "text/plain; charset=utf-8"}
    if WEBHOOK_TOKEN_FILE:
        headers["Authorization"] = f"Bearer {Path(WEBHOOK_TOKEN_FILE).read_text().strip()}"
    req = urllib.request.Request(WEBHOOK_URL, data=text.encode(), method="POST", headers=headers)
    urllib.request.urlopen(req, timeout=10).read()


def alert(state: dict, reason: str, title: str, text: str, dry_run: bool, now: float) -> bool:
    """Send unless the same reason already alerted less than COOLDOWN_S ago."""
    last = state.setdefault("alerts", {}).get(reason, 0)
    if now - last < COOLDOWN_S:
        print(f"alert '{reason}' held back (already sent {int((now - last) / 60)} min ago)")
        return False
    send(title, text, dry_run)
    if not dry_run:
        state["alerts"][reason] = now
    return True


# ── --refusals mode ──────────────────────────────────────────────────────────
def read_tail(path: Path, n: int) -> list[str]:
    with open(path, "rb") as fh:
        fh.seek(0, os.SEEK_END)
        size = fh.tell()
        fh.seek(max(0, size - n))
        lines = fh.read().decode("utf-8", "replace").splitlines()
    return lines[1:] if size > n else lines    # first line probably cut


def _ts(v: str) -> float:
    return datetime.strptime(v[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc).timestamp()


def recent_refusals(lines: list[str], now: float) -> list[dict]:
    out = []
    for line in lines:
        # cheap text pre-filter (8 MB to scan) before json.loads: tolerant to spaces
        if f'"{ROUTER}' not in line or not STATUS_403.search(line):
            continue
        try:
            d = json.loads(line)
            t = _ts(d.get("StartUTC", ""))
        except (json.JSONDecodeError, ValueError):
            continue
        if now - t > WINDOW_S or not MCP_PATH.match(d.get("RequestPath", "")):
            continue
        out.append({"ip": d.get("ClientHost", "?"), "path": d.get("RequestPath", "")[:60], "t": t})
    return out


def mode_refusals(state: dict, dry_run: bool, now: float) -> int:
    refusals = recent_refusals(read_tail(ACCESS_LOG, TAIL_BYTES), now)
    state["last_refusal_check"] = now
    print(f"{len(refusals)} MCP/OAuth refusals over {WINDOW_S // 60} min")
    if len(refusals) < REFUSAL_THRESHOLD:
        return 0
    ips = sorted({r["ip"] for r in refusals})
    paths = sorted({r["path"].split("?")[0] for r in refusals})
    alert(state, "refusals", "MCP connectors refused (403)",
          f"{len(refusals)} MCP/OAuth calls refused by the proxy in {WINDOW_S // 60} min.\n"
          f"IPs: {', '.join(ips[:8])}\nPaths: {', '.join(paths[:6])}\n"
          f"If these IPs belong to the client vendor, its ranges have changed: compare {PAGE} "
          f"with the proxy config (middleware {MIDDLEWARE}).",
          dry_run, now)
    return 1


# ── --ranges mode ────────────────────────────────────────────────────────────
def extract_ranges(page: str) -> set[str]:
    out = set()
    for m in CIDR.findall(page):
        try:
            out.add(str(ipaddress.ip_network(m, strict=False)))
        except ValueError:
            pass
    return out


def proxy_config_ranges(path: Path) -> set[str]:
    import yaml
    cfg = yaml.safe_load(path.read_text())
    src = cfg["http"]["middlewares"][MIDDLEWARE]["ipAllowList"]["sourceRange"]
    pub = set()
    for s in src:
        net = ipaddress.ip_network(s, strict=False)
        # Non-local IPv4 only: the vendor publishes no IPv6 EGRESS range, and the home
        # ranges have nothing to do in the comparison.
        if net.version == 4 and not any(net.subnet_of(h) for h in LOCAL_V4):
            pub.add(str(net))
    return pub


def mode_ranges(state: dict, dry_run: bool, now: float, page: str | None = None,
                reference: frozenset | None = None) -> int:
    reference = reference if reference is not None else load_reference()
    if page is None:
        try:
            req = urllib.request.Request(PAGE, headers={"User-Agent": "mcp-egress-sentinel/1.0"})
            page = urllib.request.urlopen(req, timeout=20).read().decode("utf-8", "replace")
        except Exception as e:  # noqa: BLE001 — every network failure counts the same
            n = state.get("page_failures", 0) + 1
            state["page_failures"] = n
            print(f"page unreachable ({type(e).__name__}), failure #{n}")
            if n >= PAGE_FAILURES_BEFORE_ALERT:
                alert(state, "page", "MCP sentinel: vendor IP page unreadable",
                      f"{n} days in a row without being able to read {PAGE} ({type(e).__name__}). "
                      f"The check of the connector ranges is no longer happening.", dry_run, now)
            return 2
    state["page_failures"] = 0
    seen = extract_ranges(page)
    if not seen:
        alert(state, "page", "MCP sentinel: no IP range found",
              f"{PAGE} answered but no longer contains any recognisable range: "
              f"the page changed shape, check by hand.", dry_run, now)
        return 2
    added = sorted(seen - reference)
    removed = sorted(reference - seen)
    config = proxy_config_ranges(PROXY_CONFIG)
    off_page = sorted(config - seen)
    state["last_ranges_check"] = now
    print(f"{len(seen)} published ranges; added={added} removed={removed} config_off_page={off_page}")
    if not (added or removed or off_page):
        return 0
    alert(state, "ranges:" + ",".join(added + ["-" + r for r in removed]),
          "Client vendor changed its IP ranges",
          f"Page: {PAGE}\nNew: {', '.join(added) or '—'}\n"
          f"Gone: {', '.join(removed) or '—'}\n"
          f"In the proxy config but no longer published: {', '.join(off_page) or '—'}\n"
          f"Update {MIDDLEWARE} in the proxy config if these are EGRESS ranges, then the "
          f"reference snapshot.", dry_run, now)
    return 1


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--refusals", action="store_true")
    g.add_argument("--ranges", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args(argv)
    state = load_state()
    now = time.time()
    rc = mode_refusals(state, a.dry_run, now) if a.refusals else mode_ranges(state, a.dry_run, now)
    save_state(state)
    return rc


if __name__ == "__main__":
    sys.exit(main())
