"""
Deterministic policy on top of LLM triage output.

Rules (order matters):
1. allowlisted -> IGNORE (LLM cannot override).
2. previously_blocked -> IGNORE (avoid duplicate blocklist noise).
3. LLM recommends manual_review / high false-positive likelihood -> MANUAL_REVIEW.
4. LLM recommends block (action or playbook) -> BLOCK.
5. isolate/disable playbooks -> ESCALATE (human or downstream automation).
6. Default -> MANUAL_REVIEW.

No external threat-intel gate (AbuseIPDB not configured).
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any


class FinalAction(str, Enum):
    BLOCK = "BLOCK"
    IGNORE = "IGNORE"
    ESCALATE = "ESCALATE"
    MANUAL_REVIEW = "MANUAL_REVIEW"


FALSE_POSITIVE_IGNORE_THRESHOLD = 0.85


@dataclass(frozen=True)
class PolicyOutcome:
    final_action: FinalAction
    reason_code: str
    human_reason: str = ""


def apply_policy(evidence: dict[str, Any], ai_decision: dict[str, Any]) -> PolicyOutcome:
    """
    ``evidence`` must include ``allowlisted``, ``previously_blocked``, and optionally ``source_ip``.
    ``ai_decision`` is the parsed LLM output (recommended_actions, recommended_playbook, etc.).
    """
    if evidence.get("allowlisted"):
        return PolicyOutcome(
            FinalAction.IGNORE,
            "allowlisted",
            "Source IP is on the allowlist; no automated block.",
        )

    if evidence.get("previously_blocked"):
        return PolicyOutcome(
            FinalAction.IGNORE,
            "already_blocked",
            "IP is already on the blocklist.",
        )

    actions = ai_decision.get("recommended_actions") or []
    if isinstance(actions, str):
        actions = [actions]
    actions = [str(a).lower() for a in actions]

    playbook = str(ai_decision.get("recommended_playbook") or "").lower()
    fp = float(ai_decision.get("false_positive_likelihood") or 0.0)

    if "manual_review" in actions or playbook == "manual_review":
        return PolicyOutcome(
            FinalAction.MANUAL_REVIEW,
            "llm_manual_review",
            "Model recommended manual review.",
        )

    if fp >= FALSE_POSITIVE_IGNORE_THRESHOLD:
        return PolicyOutcome(
            FinalAction.IGNORE,
            "high_false_positive_likelihood",
            "False-positive likelihood exceeds policy threshold.",
        )

    if "block_ip" in actions or playbook in ("block_ip_and_notify",):
        return PolicyOutcome(
            FinalAction.BLOCK,
            "llm_recommend_block",
            "Model recommended block; policy permits blocklist update.",
        )

    if playbook in ("isolate_host_and_notify", "disable_user_and_notify"):
        return PolicyOutcome(
            FinalAction.ESCALATE,
            "llm_escalate_playbook",
            "Playbook requires host/user actions beyond blocklist.",
        )

    conf = float(ai_decision.get("confidence") or 0.0)
    risk = int(ai_decision.get("risk_score") or 0)

    if risk >= 75 and conf >= 0.75:
        return PolicyOutcome(
            FinalAction.MANUAL_REVIEW,
            "high_risk_default_review",
            "High risk score with no explicit block recommendation; send to review.",
        )

    return PolicyOutcome(
        FinalAction.MANUAL_REVIEW,
        "default_conservative",
        "No automatic block path matched; manual review.",
    )
