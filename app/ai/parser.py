"""Parse raw LLM JSON text into validated AIDecision models."""

import json
from typing import Any, Dict, FrozenSet

from pydantic import ValidationError

from app.ai.exceptions import LLMParseError
from app.ai.schemas import AIDecision

_DECISION_KEYS: FrozenSet[str] = frozenset(
    {
        "classification",
        "confidence",
        "severity",
        "risk_score",
        "recommended_playbook",
        "false_positive_likelihood",
        "recommended_actions",
        "explanation",
    }
)


def parse_decision(raw_text: str) -> AIDecision:
    """Parse and validate JSON into an ``AIDecision`` (ignores unknown top-level keys)."""
    text = raw_text.strip()
    try:
        data: Any = json.loads(text)
    except json.JSONDecodeError as exc:
        raise LLMParseError(f"Invalid JSON: {exc}") from exc

    if not isinstance(data, dict):
        raise LLMParseError("Decision payload must be a JSON object")

    filtered: Dict[str, Any] = {k: data[k] for k in _DECISION_KEYS if k in data}
    missing = _DECISION_KEYS - filtered.keys()
    if missing:
        raise LLMParseError(f"Missing required keys: {sorted(missing)}")

    try:
        return AIDecision(**filtered)
    except ValidationError as exc:
        raise LLMParseError(f"Schema validation failed: {exc}") from exc
