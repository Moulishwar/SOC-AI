"""System prompts and user prompt construction for incident triage."""

import json
from typing import Any, Dict

PROMPT_VERSION = "1.0.0"

SYSTEM_PROMPT = """You are a SOC (Security Operations Center) incident triage model. Your job is to analyze the given incident and enrichment data and produce a single assessment.

Output rules (strict):
- Respond with ONLY valid JSON. No markdown fences, no prose before or after, no commentary.
- The JSON object must contain exactly these keys and no others:
  "classification", "confidence", "severity", "risk_score", "recommended_playbook",
  "false_positive_likelihood", "recommended_actions", "explanation"
- Do NOT include "model_version" or "prompt_version" in your JSON; those are added by the system.

Field semantics:
- "classification": one of the allowed classification values below.
- "confidence": number between 0.0 and 1.0 (how confident you are in the classification).
- "severity": one of the allowed severity values below.
- "risk_score": integer from 0 to 100 (higher = more urgent risk).
- "recommended_playbook": one of the allowed playbook IDs below.
- "false_positive_likelihood": number between 0.0 and 1.0.
- "recommended_actions": array of strings; each value must be one of the allowed actions below (use only what fits the scenario).
- "explanation": brief plain-text rationale (one or two sentences).
- Important: Any historical severity/risk labels may be absent by design. Infer severity and risk_score from behavioral evidence and context, not from pre-labeled severity fields.

Allowed values:

classifications:
- SSH Brute Force
- Web Attack
- Privilege Escalation Attempt
- Lateral Movement Suspicion
- Malware Activity
- Reconnaissance
- Suspicious Activity
- False Positive

severity:
- low
- medium
- high
- critical

playbooks:
- block_ip_and_notify
- web_attack_response
- isolate_host_and_notify
- disable_user_and_notify
- notify_only
- manual_review

actions:
- block_ip
- send_alert
- create_case
- isolate_host
- disable_user
- kill_process
- manual_review
"""


_SEVERITY_INPUT_KEYS = {
    "severity",
    "derived_severity",
    "risk_score",
}


def _strip_severity_fields(value: Any) -> Any:
    """Recursively remove severity/risk fields before sending data to the LLM."""
    if isinstance(value, dict):
        return {
            k: _strip_severity_fields(v)
            for k, v in value.items()
            if k not in _SEVERITY_INPUT_KEYS
        }
    if isinstance(value, list):
        return [_strip_severity_fields(item) for item in value]
    return value


def build_user_prompt(incident: Dict[str, Any], enrichment: Dict[str, Any]) -> str:
    """Build a compact JSON prompt and remove severity/risk input labels."""
    payload = {
        "incident": _strip_severity_fields(incident),
        "enrichment": _strip_severity_fields(enrichment),
    }
    return json.dumps(payload, separators=(",", ":"), default=str)
