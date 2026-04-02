"""
Poll ``app/storage/blocklist.json`` for mtime changes and push the full list to Ubuntu.

Use when you edit the file by hand (not only via Python). Requires the same
``.env`` as the main app: ``BLOCKLIST_SYNC_URL`` and ``BLOCKLIST_SYNC_SECRET``.

Run from repo root::

    conda activate soc
    python scripts/watch_blocklist_sync.py

Interval: ``BLOCKLIST_WATCH_POLL_SEC`` (default 3 seconds).
"""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

try:
    from dotenv import load_dotenv

    load_dotenv(_REPO_ROOT / ".env")
except ImportError:
    pass

from app.remediation.remote_sync import push_blocklist_to_remote
from app.storage import BLOCKLIST_PATH

POLL_SEC = float(os.getenv("BLOCKLIST_WATCH_POLL_SEC", "3"))


def main() -> None:
    if not (os.getenv("BLOCKLIST_SYNC_URL") or "").strip():
        print("BLOCKLIST_SYNC_URL is not set; nothing to do.", file=sys.stderr)
        sys.exit(1)
    last_mtime: float | None = None
    while True:
        try:
            if BLOCKLIST_PATH.exists():
                m = BLOCKLIST_PATH.stat().st_mtime
                if last_mtime is None:
                    last_mtime = m
                    push_blocklist_to_remote()
                elif m != last_mtime:
                    last_mtime = m
                    push_blocklist_to_remote()
        except Exception as exc:
            print(f"[watch_blocklist_sync] error: {exc}", file=sys.stderr)
        time.sleep(POLL_SEC)


if __name__ == "__main__":
    main()
