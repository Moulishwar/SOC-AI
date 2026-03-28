"""Merge bundle-derived fields with allowlist / blocklist / reputation for LLM enrichment."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from app.enrichment.allowlist import is_allowlisted
from app.enrichment.history import is_previously_blocked
from app.enrichment.reputation import get_ip_reputation


def gather_enrichment(
    ip: str,
    *,
    incident_bundle: dict[str, Any] | None = None,
    allowlist_path: Path | None = None,
    blocklist_path: Path | None = None,
) -> dict[str, Any]:
    """
    Build enrichment dict for DecisionEngine: policy inputs + export pass-through.

    ``incident_bundle`` is the exported JSON (incident + alert_count + alerts + sample_events).
    """
    bundle = incident_bundle or {}
    base: dict[str, Any] = {
        "allowlisted": is_allowlisted(ip, path=allowlist_path),
        "previously_blocked": is_previously_blocked(ip, path=blocklist_path),
        "threat_intel": get_ip_reputation(ip),
        "alert_count": bundle.get("alert_count"),
        "alerts": bundle.get("alerts", []),
        "sample_events": bundle.get("sample_events", []),
    }
    return base
