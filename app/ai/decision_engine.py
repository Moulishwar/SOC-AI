"""
SOC incident triage via LLM.

Example (from repo root, with ``PYTHONPATH=.`` or an installed package)::

    from app.ai.decision_engine import DecisionEngine

    decision_engine = DecisionEngine()
    decision = decision_engine.analyze(
        incident=incident_dict,
        enrichment=enrichment_dict,
    )

Use :func:`analyze_with_fallback` when a non-throwing degraded result is acceptable.
"""

from __future__ import annotations

import time
from typing import Any, Dict, Optional

from app.ai.client import LLMClient
from app.ai.exceptions import LLMGenerationError, LLMParseError
from app.ai.parser import parse_decision
from app.ai.prompts import PROMPT_VERSION, SYSTEM_PROMPT, build_user_prompt

_FALLBACK_BODY: Dict[str, Any] = {
    "classification": "Suspicious Activity",
    "confidence": 0.0,
    "severity": "medium",
    "risk_score": 50,
    "recommended_playbook": "manual_review",
    "false_positive_likelihood": 0.5,
    "recommended_actions": ["manual_review"],
    "explanation": "LLM decision unavailable; fallback to manual review.",
}


def get_fallback_decision(model_name: Optional[str] = None) -> Dict[str, Any]:
    """Return the static manual-review fallback decision (no LLM call)."""
    out = dict(_FALLBACK_BODY)
    out["model_version"] = model_name
    out["prompt_version"] = PROMPT_VERSION
    out["latency_seconds"] = 0.0
    return out


class DecisionEngine:
    """Orchestrates prompt build, LLM call, parse, and metadata attachment."""

    def __init__(self, client: Optional[LLMClient] = None) -> None:
        self._client = client if client is not None else LLMClient()

    def startup_info(self) -> dict:
        """Return non-secret LLM runtime configuration for startup checks."""
        return self._client.startup_info()

    def analyze(self, incident: dict, enrichment: dict) -> dict:
        """Run triage; raises ``LLMGenerationError`` or ``LLMParseError`` on failure."""
        user_prompt = build_user_prompt(incident, enrichment)
        t0 = time.perf_counter()
        raw = self._client.generate_json(SYSTEM_PROMPT, user_prompt)
        latency_seconds = time.perf_counter() - t0

        decision = parse_decision(raw)
        out = decision.model_dump()
        out["model_version"] = self._client.model
        out["prompt_version"] = PROMPT_VERSION
        out["latency_seconds"] = round(latency_seconds, 6)
        return out

    def analyze_with_fallback(self, incident: dict, enrichment: dict) -> dict:
        """
        Same as :meth:`analyze`, but returns a fixed manual-review decision
        if generation or parsing fails (does not raise for those cases).
        """
        try:
            return self.analyze(incident, enrichment)
        except (LLMGenerationError, LLMParseError):
            merged = get_fallback_decision(model_name=self._client.model)
            return merged
