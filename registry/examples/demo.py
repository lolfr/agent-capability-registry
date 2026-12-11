"""Broker-free walkthrough of the registry, using the example manifests.

    python examples/demo.py            (from the registry/ directory)

1. the four example manifests are "declared" (as the host collector would do);
2. their health signals arrive: they become active, conflicts are computed;
3. a new presence producer replaces the old one — the consumer's question
   `resolve("presence.estimate")` keeps working and its manifest never changes.
"""
from __future__ import annotations

import glob
import os
import sys

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "client"))

from kanaloa.registry import Registry  # noqa: E402
import kanaloa_client as kan  # noqa: E402


class Clock:
    t = 1_800_000_000.0

    def __call__(self):
        return self.t


def show(title, reg):
    print(f"\n== {title}")
    for c in reg.conflicts():
        print(f"   conflict {c['kind']:<18} {','.join(c['services']):<45} {c['detail']}")


def resolve(reg, t):
    client_side = kan.Registry()                     # what a consumer holds in memory
    client_side.apply_snapshot(reg.snapshot("demo", "demo"))
    return [(p["service_id"], p["status"]) for p in client_side.resolve(t)]


def main():
    clock = Clock()
    reg = Registry(clock=clock)
    for path in sorted(glob.glob(os.path.join(HERE, "manifests", "*.yml"))):
        with open(path, encoding="utf-8") as fh:
            reg.declare(yaml.safe_load(fh), os.path.relpath(path, HERE))
    for sid in ("weather-station", "presence-estimator", "morning-briefing", "notifier"):
        reg.presence(sid, True)
    reg.diff_conflicts()
    snap = reg.snapshot("demo", "demo")
    print(f"services: {snap['counts']['services']}, active: {snap['counts']['active']}, "
          f"types: {len(snap['types'])}")
    show("after start-up", reg)
    print("   resolve(presence.estimate) ->", resolve(reg, "presence.estimate"))

    # A rewrite of the presence service ships under a NEW service_id.
    clock.t += 60
    v2 = {"service_id": "presence-fusion", "role": "arm", "domain": "presence", "version": "1.0.0",
          "owns": [{"question": "where is {subject}", "subjects": ["resident", "guest"]}],
          "produces": [{"type": "presence.estimate", "level": 1, "schema_version": 1, "freshness_s": 30,
                        "precision": "room"}],
          "consumes": [{"type": "phone.focus", "schema_version": 1}]}
    reg.announce(v2)
    reg.presence("presence-fusion", True)
    appeared, _ = reg.diff_conflicts()
    show("both presence producers alive (overlap during the migration)", reg)
    print("   new:", sorted(c["kind"] for c in appeared))

    clock.t += 60
    reg.presence("presence-estimator", False)        # old one stopped: its LWT says offline
    _, resolved = reg.diff_conflicts()
    show("old producer stopped", reg)
    print("   resolved:", sorted(c["kind"] for c in resolved))
    print("   resolve(presence.estimate) ->", resolve(reg, "presence.estimate"))
    print("   notifier manifest unchanged: it only ever named the type 'presence.estimate'.")


if __name__ == "__main__":
    main()
