"""
POST allowlisted systemd unit start to the Ubuntu SOC API (optional).

Set ``LOG_TAMPERING_REMEDIATE_URL`` (e.g. ``http://ubuntu:8443/v1/remediate``),
``LOG_TAMPERING_REMEDIATE_ENABLED=1``, and the same Bearer secret as blocklist sync
(``BLOCKLIST_SYNC_SECRET`` or ``BLOCKLIST_SYNC_TOKEN``).
"""

from __future__ import annotations

import logging
import os

import httpx

logger = logging.getLogger(__name__)

REMEDIATE_PREFIX = "log_tampering:"


def service_from_attack_type(attack_type: str | None) -> str | None:
    """
    Parse ``log_tampering:elastic-agent`` -> ``elastic-agent``.
    Returns None for missing, bad format, or ``log_tampering:unknown``.
    """
    if not attack_type or not isinstance(attack_type, str):
        return None
    at = attack_type.strip()
    if not at.startswith(REMEDIATE_PREFIX):
        return None
    suffix = at[len(REMEDIATE_PREFIX) :].strip()
    if not suffix or suffix == "unknown":
        return None
    return suffix


def _remediate_enabled() -> bool:
    v = (os.getenv("LOG_TAMPERING_REMEDIATE_ENABLED") or "").strip().lower()
    return v in ("1", "true", "yes", "on")


def _remediate_token() -> str | None:
    return os.getenv("BLOCKLIST_SYNC_SECRET") or os.getenv("BLOCKLIST_SYNC_TOKEN")


def push_remediate_to_remote(service: str) -> None:
    """
    POST ``{"service": "<unit>"}`` to ``LOG_TAMPERING_REMEDIATE_URL``.
    Swallows errors (logs warning); does not raise.
    """
    if not _remediate_enabled():
        return
    url = (os.getenv("LOG_TAMPERING_REMEDIATE_URL") or "").strip()
    if not url:
        return
    token = _remediate_token()
    if not token:
        logger.warning(
            "LOG_TAMPERING_REMEDIATE_URL is set but BLOCKLIST_SYNC_SECRET / BLOCKLIST_SYNC_TOKEN is missing; skip remediate"
        )
        return
    payload = {"service": service.strip()}
    headers = {"Authorization": f"Bearer {token}"}
    try:
        with httpx.Client(timeout=60.0) as client:
            r = client.post(url, json=payload, headers=headers)
            if r.status_code >= 400:
                logger.warning(
                    "Log tampering remediate failed: %s %s",
                    r.status_code,
                    r.text[:500],
                )
    except Exception as exc:
        logger.warning("Log tampering remediate error: %s", exc, exc_info=False)


def after_log_tampering_insert(_raw: dict, normalized: dict) -> None:
    """Called after a new log-tampering alert row is stored; may POST to Ubuntu."""
    svc = service_from_attack_type(normalized.get("attack_type"))
    if not svc:
        return
    push_remediate_to_remote(svc)
