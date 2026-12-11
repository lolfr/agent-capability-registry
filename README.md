# agent-capability-registry

[![tests](https://github.com/lolfr/agent-capability-registry/actions/workflows/tests.yml/badge.svg)](https://github.com/lolfr/agent-capability-registry/actions/workflows/tests.yml)

A capability registry where every service publishes a manifest of what it produces, consumes and owns, plus an OAuth 2.1 gateway that lets a hosted AI assistant call private MCP servers through one fail-closed front door.

Both pieces come from a personal home-automation platform ("lifeOS") running on two Raspberry Pi 5 boards and a few Macs, with about 160 containers. They are published here as one repository with two independent Python packages:

| Package | What it is | Runtime deps |
|---|---|---|
| [`registry/`](registry/) — **Kanaloa** | Control plane of a service bus: manifests, liveness, contract conflicts, `resolve(type)` | paho-mqtt, PyYAML (jsonschema, PyMySQL optional) |
| [`gateway/`](gateway/) — **mcp-gate** | OAuth 2.1 authorization server + MCP reverse proxy with a per-server tool allow-list | Starlette, httpx, PyYAML |

They share no code. They sit in one repository because they solve two halves of the same problem: how agents find out what the system can do, and how an external agent reaches those capabilities safely.

## Why this exists

**Kanaloa.** The platform was being migrated piece by piece out of a monolithic assistant. During that migration three services ended up publishing location and transit data with different sources, freshness and precision. None of them was the designated owner. Whichever message reached the bus last won, so the value changed on every refresh for no visible reason. Kanaloa (the Hawaiian ocean god, whose form is the octopus) is the registry that answers "who produces what, who owns which question, who consumes what". It makes duplicates visible before a consumer runs into them.

The rule it enforces: **a service subscribes to a *type* of fact (`presence.estimate`), never to a named producer. When a producer is replaced, the consumer does not change.**

**mcp-gate.** The Claude app's remote MCP connectors (iPhone, iPad, web) are called from Anthropic's cloud, not from the device. So a home MCP server needs a public HTTPS URL and OAuth, and none of the homelab's MCP servers had any authentication. Instead of adding auth to each one, a single gate handles authorization, consent, token binding and tool filtering, with no secrets to store.

## What it demonstrates

- **Contract-first service design.** Manifests declare role, owned questions, and produced and consumed `domain.object` types, each with a schema version, freshness and precision. A hand-written validator and a JSON Schema are kept in agreement by a test.
- **Conflicts are detected and published, never arbitrated.** There are six kinds: `owner_duplicate`, `producer_duplicate`, `orphan_consumer`, `orphan_producer`, `schema_mismatch`, `recipe_incomplete`. The registry does not route anything, so it cannot pick a winner. A human decides and edits a manifest.
- **Degradable control plane.** If Kanaloa stops, every service keeps working on the last retained snapshot. Persistence is optional, and Kanaloa can bootstrap from the retained MQTT message instead.
- **Honest liveness and health.** MQTT last-will messages drive `active`/`absent`. The health file is touched only while the broker connection is up. Rejected manifests stay visible in the snapshot instead of vanishing into a log line.
- **OAuth 2.1 done narrowly.** RFC 8414 and RFC 9728 metadata, dynamic registration (RFC 7591) limited to known callbacks, mandatory PKCE S256, single-use codes, tokens bound to one server, rotating refresh tokens with family revocation on replay (RFC 9700), RFC 7009 revocation, and RFC 9457 `problem+json` errors.
- **Defence in depth for a public endpoint.** The proxy only accepts the client vendor's published egress ranges. Consent goes through a passkey SSO, and the gate re-verifies the SSO cookie itself rather than trusting a forgeable header. A tool allow-list is enforced *before* the upstream sees the call, and `tools/list` is filtered too. A sentinel detects the one failure mode that is otherwise silent: the vendor changing its IP ranges.

## Architecture

### Kanaloa: the registry (control plane only)

```mermaid
flowchart LR
  subgraph services["services (each embeds kanaloa_client.py)"]
    S1["sensor<br/>weather-station"]
    S2["arm<br/>presence-estimator"]
    S3["central<br/>morning-briefing"]
    S4["consumer<br/>notifier"]
  end
  D["host collector<br/>*/kanaloa.yml → declared/"] -->|scan| K
  services -->|"announce (manifest)<br/>on every connect"| B[(MQTT broker)]
  services -->|"sys/&lt;id&gt;/status<br/>retained + LWT"| B
  B --> K["Kanaloa<br/>registry · lifecycle · conflicts"]
  K -->|"registry (retained snapshot)"| B
  K -->|"events (deltas)"| B
  B -->|"snapshot + deltas<br/>resolve(type), owner(question)"| services
  K -. optional .-> DB[(MySQL rebuild source)]
  K -. optional .-> I["ingest endpoint<br/>(conflict facts)"]
```

MQTT stays the data plane. Kanaloa never carries, routes or transforms a fact. Lifecycle:

```
declared ──(online)──▶ active ──(LWT offline)──▶ absent
   │                                               │
   │ 14 days without ever being seen alive         │ 30 days without coming back
   │ (counted from when the manifest file          │
   │  disappeared from disk)                       │
   ▼                                               ▼
expired ◀──────────────────────────────────────────┘   (an announce brings it back)
```

Roles are `sensor` (brings a fact in), `arm` (keeps state and is the single owner of a question), `central` (assembles arm outputs into level-2 "proteins" through recipes) and `consumer` (renders something decided elsewhere). Facts have a `level`: 0 for a raw atom, 1 for a per-domain synthesis, 2 for a cross-domain synthesis.

### mcp-gate: the public front door

```
owner's phone ──(passkey, once per connector)──▶ /authorize ──────────────┐   [proxy: sso middleware]
                                                                          ▼
hosted assistant (vendor cloud) ─▶ https://mcp.example.com/<srv>/mcp ─▶ mcp-gate ─▶ private MCP server
       [proxy: vendor egress ranges only]        OAuth · token bound to <srv> · tool allow-list   (by container name, no port)
```

| Attack | What stops it |
|---|---|
| Anyone on the Internet calling `/<srv>/mcp` | Source IP outside the vendor's egress ranges → 403 at the proxy; then no token → 401 |
| Another user of the same assistant adding the URL as a connector | They do come from the vendor's IPs, but must pass `/authorize`, which requires the owner's passkey |
| A compromised neighbour container forging `X-Auth-User` | Ignored: only the signed SSO cookie, re-verified by the gate, counts |
| A client redirecting the code to its own server | `redirect_uri` limited to the assistant's callbacks, at registration and at authorization |
| Code interception | PKCE S256 mandatory, code single-use and valid for 5 min |
| Refresh-token theft | Rotation; replaying an old token revokes the whole family |
| Theft of `gate.db` | Only SHA-256 hashes are stored; no token in it is usable |
| A dangerous tool added upstream later | Allow-list: invisible in `tools/list` and refused until it is written into `servers.yml` |

Not covered, by design: whatever is read through a connector transits through the vendor. A compromised assistant account can use the connectors already authorized until `revoke-all`.

## Results (from the production deployment)

These figures come from the deployment notes of the private system. The code here is the same logic, translated and generalized.

- **Kanaloa** has been deployed since 2026-09-03. A November audit found the registry knew **17 services for about 161 containers**, and **6 manifests had been rejected silently for weeks**: two used a role that does not exist, and four were free-form files saved under the reserved name. That audit is why rejections now live in the snapshot. After the fixes the registry reported **22 services, 11 active, 0 producer duplicates** (thanks to explicit `shared_types`), **36 orphan conflicts**, and 1 remaining rejection. Most orphans are producers running outside Docker (phone, Macs, ESP32 nodes) that do not announce yet. They are declaration gaps, not proof that the producers are missing.
- **mcp-gate** went live on 2026-11-23 in front of **six MCP servers**. The full OAuth flow (register → consent → token → `tools/list` → `tools/call`) was validated from the iOS app, and calls from mobile data outside the home network and VPN received the expected 403. Calls to tools outside the allow-list were refused before reaching the upstream, and a token issued for one server got 403 on another. Write tools were opened later, one by one, by editing the allow-list. No server exposes a delete tool.
- **Tests in this repository:** 85 (58 registry, 18 gateway, 9 sentinel), all offline, with no broker, SSO or upstream needed.

## Running it

```sh
python -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m pytest                       # 85 tests, offline
```

**Registry walkthrough with no broker.** This shows conflicts appearing and resolving while a producer is replaced:

```sh
cd registry && ../.venv/bin/python examples/demo.py
```

```
== both presence producers alive (overlap during the migration)
   conflict owner_duplicate    presence-estimator,presence-fusion   {'question': 'where is {subject}', ...}
   conflict producer_duplicate presence-estimator,presence-fusion   {'type': 'presence.estimate', 'level': 1}
== old producer stopped
   resolved: ['owner_duplicate', 'producer_duplicate']
   resolve(presence.estimate) -> [('presence-fusion', 'active'), ('presence-estimator', 'absent')]
```

**Registry with a real broker:** `registry/docker-compose.example.yml` (Mosquitto + Kanaloa, in-memory).

**Gateway, locally:**

```sh
cd gateway
GATE_CONFIG=servers.example.yml GATE_DB=/tmp/gate.db ../.venv/bin/uvicorn mcp_gate.gate:create_app --factory --port 8080
curl -s localhost:8080/.well-known/oauth-authorization-server
curl -si -X POST localhost:8080/notes/mcp        # 401 + WWW-Authenticate pointing to the resource metadata
```

In a real deployment the gate sits behind a reverse proxy configured like `gateway/deploy/traefik-mcp.example.yml`, and `SSO_VERIFY_URL` points to a forward-auth endpoint. Any SSO that follows the Traefik `forwardAuth` contract works: it returns 200 with `X-Auth-User` for a valid session cookie, or a redirect to the login page otherwise. The egress ranges must be the ones the vendor publishes ([Anthropic's list](https://platform.claude.com/docs/en/api/ip-addresses)). The values in this repository are documentation placeholders. Run `gateway/tools/egress_sentinel.py --ranges` daily and `--refusals` every 15 minutes from cron.

## Status & limitations

- This is extracted from a personal homelab and was translated (identifiers, messages and manifest keys from French to English) and generalized for publication. Infrastructure dependencies are replaced by interfaces or configuration. The broker address, the optional MySQL store, the optional ingest endpoint for conflict facts, the SSO forward-auth URL and the alert webhook are all settings, and nothing points to a real host.
- Kanaloa's registry logic, lifecycle and conflict rules are what runs in production. The `NullStore`/`MySQLStore` split and the SQL DDL in `registry/schema/` were written for this publication: the private version talks to one MariaDB table directly.
- Kanaloa has no HTTP API on purpose: the retained snapshot is the read path. It does not handle several brokers, and it only discovers services outside the collector's host through their `announce`.
- mcp-gate buffers `tools/list` responses so it can filter them; everything else is streamed. `servers.yml` is read at start-up, so a restart is needed after an edit. There is one connector per upstream server: an aggregated single connector was ruled out because sessions and tool namespaces would have to be rewritten.
- The IP allow-list lives in the reverse proxy, not in the gate. The gate alone is still fail-closed (OAuth on every route), but the deployment relies on both layers.
- Single-owner by design: one SSO account may give consent. This is not a multi-tenant authorization server.

## License

Copyright (C) 2026 Laurent.

Licensed under the GNU Affero General Public License v3.0 or later. See [LICENSE](LICENSE).
