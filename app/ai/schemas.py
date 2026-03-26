"""Pydantic models for AI decision output."""

from typing import List, Optional

from pydantic import BaseModel, Field, field_validator


class AIDecision(BaseModel):
    """Structured SOC triage decision from the LLM."""

    classification: str
    confidence: float = Field(ge=0.0, le=1.0)
    severity: str
    risk_score: int = Field(ge=0, le=100)
    recommended_playbook: str
    false_positive_likelihood: float = Field(ge=0.0, le=1.0)
    recommended_actions: List[str]
    explanation: str
    model_version: Optional[str] = None
    prompt_version: Optional[str] = None

    @field_validator("recommended_actions", mode="before")
    @classmethod
    def ensure_action_list(cls, v: object) -> List[str]:
        if v is None:
            return []
        if isinstance(v, list):
            return [str(x) for x in v]
        raise TypeError("recommended_actions must be a list of strings")
