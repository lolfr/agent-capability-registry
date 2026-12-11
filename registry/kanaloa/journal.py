"""Local JSONL journal, one file per day: announces, transitions, conflicts, rejections."""
from __future__ import annotations

import json
import logging
import os
import threading
from datetime import datetime, timezone

log = logging.getLogger("kanaloa.journal")


class Journal:
    def __init__(self, data_dir: str):
        self.dir = data_dir
        self._lock = threading.Lock()
        try:
            os.makedirs(data_dir, exist_ok=True)
        except OSError as e:
            log.warning("journal: %s not accessible (%s)", data_dir, e)

    def write(self, record_kind: str, /, **fields) -> None:
        rec = {"kind": record_kind, "ts": datetime.now(tz=timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")}
        if "kind" in fields:                       # e.g. conflicts: their own `kind` becomes conflict_kind
            fields["conflict_kind"] = fields.pop("kind")
        rec.update(fields)
        path = os.path.join(self.dir, f"journal-{rec['ts'][:10]}.jsonl")
        try:
            with self._lock, open(path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec, ensure_ascii=False, default=str) + "\n")
        except OSError as e:
            log.debug("journal write: %s", e)
