"""
Push full ``blocked_ips`` from disk to the Ubuntu blocklist sync API (optional).

Set ``BLOCKLIST_SYNC_URL`` (e.g. ``http://ubuntu:8443/v1/sync``) and
``BLOCKLIST_SYNC_SECRET`` (or ``BLOCKLIST_SYNC_TOKEN``) to enable.
Uses ``Authorization: Bearer <token>`` so secrets are not sent in JSON bodies.
"""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Any

import httpx

logger = logging.getLogger(__name__)


def _sync_token() -> str | None:
    return os.getenv("BLOCKLIST_SYNC_SECRET") or os.getenv("BLOCKLIST_SYNC_TOKEN")


def push_blocklist_to_remote(path: Path | None = None) -> None:
    """
    POST current blocklist ``blocked_ips`` to ``BLOCKLIST_SYNC_URL``.
    Swallows errors (logs warning); does not raise.
    """
    url = (os.getenv("BLOCKLIST_SYNC_URL") or "").strip()
    if not url:
        return
    token = _sync_token()
    if not token:
        logger.warning(
            "BLOCKLIST_SYNC_URL is set but BLOCKLIST_SYNC_SECRET / BLOCKLIST_SYNC_TOKEN is missing; skip remote sync"
        )
        return

    from app.remediation.blocklist import read_blocklist

    data = read_blocklist(path=path)
    ips: list[str] = list(data.get("blocked_ips") or [])
    payload: dict[str, Any] = {"blocked_ips": ips}
    headers = {"Authorization": f"Bearer {token}"}
    try:
        with httpx.Client(timeout=15.0) as client:
            r = client.post(url, json=payload, headers=headers)
            if r.status_code >= 400:
                logger.warning(
                    "Blocklist remote sync failed: %s %s",
                    r.status_code,
                    r.text[:500],
                )
    except Exception as exc:
        logger.warning("Blocklist remote sync error: %s", exc, exc_info=False)
