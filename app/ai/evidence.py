"""
Build incident + enrichment payloads for the LLM from export bundles.

Keeps a single place to extend evidence shape for policy and DecisionEngine.
"""

from __future__ import annotations

from typing import Any


def build_evidence(
    incident: dict[str, Any],
    alerts: list[dict[str, Any]],
    base_enrichment: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    """
    Return ``(incident_for_llm, enrichment_for_llm)`` for :meth:`DecisionEngine.analyze`.

    ``base_enrichment`` should already include allowlist/blocklist/threat_intel and
    alert_count / alerts / sample_events from :func:`app.enrichment.gather.gather_enrichment`.
    """
    incident_out = dict(incident)
    enrichment_out = dict(base_enrichment)
    # Optional context for the model (not severity labels — prompts strip those elsewhere)
    enrichment_out["alert_rows"] = len(alerts)
    enrichment_out["source_ip"] = incident.get("source_ip")
    return incident_out, enrichment_out
