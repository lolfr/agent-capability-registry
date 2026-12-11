"""cli.py — administration of granted accesses.

  docker exec mcp-gate python -m mcp_gate.cli list         # live accesses (per token family)
  docker exec mcp-gate python -m mcp_gate.cli revoke-all   # cut EVERYTHING, right now

After `revoke-all`, every connector asks for consent (passkey) again on its next call.
"""
import json
import sys
import time

from .gate import DB_PATH
from .store import Store


def main(argv: list[str]) -> int:
    st = Store(DB_PATH)
    cmd = argv[1] if len(argv) > 1 else "list"
    if cmd == "list":
        for t in st.list_tokens():
            print(f"{t['family']}  {t['name'] or '?':20.20}  {t['user']:8}  "
                  f"{','.join(json.loads(t['servers']))}  "
                  f"until {time.strftime('%Y-%m-%d %H:%M', time.localtime(t['until']))}")
        return 0
    if cmd == "revoke-all":
        print(f"{st.revoke_all()} token(s) revoked")
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
