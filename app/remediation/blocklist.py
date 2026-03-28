"""Append-only blocklist file for downstream enforcement (e.g. Ubuntu firewall)."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.storage import BLOCKLIST_PATH

_DEFAULT: dict[str, Any] = {"blocked_ips": [], "updated_at": None}


def _read(path: Path) -> dict[str, Any]:
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(_DEFAULT, indent=2), encoding="utf-8")
        return dict(_DEFAULT)
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return dict(_DEFAULT)


def _write(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")


def add_ip_to_blocklist(ip: str, *, path: Path | None = None) -> bool:
    """
    Idempotently add ``ip`` to ``blocked_ips``. Returns True if a new IP was added.
    """
    if not ip or not str(ip).strip():
        return False
    ip = str(ip).strip()
    p = path if path is not None else BLOCKLIST_PATH
    data = _read(p)
    ips: list[str] = list(data.get("blocked_ips") or [])
    if ip in ips:
        return False
    ips.append(ip)
    data["blocked_ips"] = ips
    data["updated_at"] = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    _write(p, data)
    return True
