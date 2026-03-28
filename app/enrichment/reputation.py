"""Threat reputation (AbuseIPDB etc.). Not configured in this deployment — stub for future use."""

from __future__ import annotations

from typing import Any


def get_ip_reputation(_ip: str) -> dict[str, Any]:
    """
    Return a structured threat-intel placeholder.

    When AbuseIPDB or similar is wired, replace with real scores.
    """
    return {
        "abuse_score": None,
        "provider": None,
        "note": "not_configured",
    }
