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


def read_blocklist(path: Path | None = None) -> dict[str, Any]:
    """Return the blocklist document (``blocked_ips``, ``updated_at``)."""
    p = path if path is not None else BLOCKLIST_PATH
    return _read(p)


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
    from app.remediation.remote_sync import push_blocklist_to_remote

    push_blocklist_to_remote(p)
    return True


def remove_ip_from_blocklist(ip: str, *, path: Path | None = None) -> bool:
    """
    Remove ``ip`` from ``blocked_ips`` if present. Returns True if an IP was removed.
    """
    if not ip or not str(ip).strip():
        return False
    ip = str(ip).strip()
    p = path if path is not None else BLOCKLIST_PATH
    data = _read(p)
    ips: list[str] = list(data.get("blocked_ips") or [])
    if ip not in ips:
        return False
    data["blocked_ips"] = [x for x in ips if x != ip]
    data["updated_at"] = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    _write(p, data)
    from app.remediation.remote_sync import push_blocklist_to_remote

    push_blocklist_to_remote(p)
    return True
