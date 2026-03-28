"""Block history: read app/storage/blocklist.json for prior blocks."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from app.storage import BLOCKLIST_PATH

_DEFAULT: dict[str, Any] = {"blocked_ips": [], "updated_at": None}


def _ensure_file(path: Path) -> None:
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(_DEFAULT, indent=2), encoding="utf-8")


def load_blocklist(path: Path | None = None) -> dict[str, Any]:
    p = path if path is not None else BLOCKLIST_PATH
    _ensure_file(p)
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return dict(_DEFAULT)


def is_previously_blocked(ip: str, *, path: Path | None = None) -> bool:
    """Return True if ip appears in blocked_ips."""
    if not ip or not str(ip).strip():
        return False
    data = load_blocklist(path=path)
    ips = data.get("blocked_ips") or []
    return str(ip).strip() in ips
