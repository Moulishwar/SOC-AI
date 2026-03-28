"""Load allowlisted IPs from app/storage/allowlist.json."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from app.storage import ALLOWLIST_PATH

_DEFAULT: dict[str, Any] = {"allowlisted_ips": []}


def _ensure_file(path: Path) -> None:
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(_DEFAULT, indent=2), encoding="utf-8")


def load_allowlist(path: Path | None = None) -> dict[str, Any]:
    """Return full allowlist document (mutate not persisted here)."""
    p = path if path is not None else ALLOWLIST_PATH
    _ensure_file(p)
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return dict(_DEFAULT)


def is_allowlisted(ip: str, *, path: Path | None = None) -> bool:
    """Return True if ip is in allowlisted_ips (exact string match)."""
    if not ip or not str(ip).strip():
        return False
    data = load_allowlist(path=path)
    ips = data.get("allowlisted_ips") or []
    return str(ip).strip() in ips
