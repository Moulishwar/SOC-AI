"""System prompts and user prompt construction for incident triage."""

import json
from typing import Any, Dict

PROMPT_VERSION = "1.0.0"

ALLOWED_CLASSIFICATIONS = (
    "SSH Brute Force",
    "Web Attack",
    "SQL Injection",
    "Privilege Escalation Attempt",
    "Lateral Movement Suspicion",
    "Malware Activity",
    "Reconnaissance",
    "Suspicious Activity",
    "False Positive",
)

ALLOWED_SEVERITIES = ("low", "medium", "high", "critical")

ALLOWED_PLAYBOOKS = (
    "block_ip_and_notify",
    "web_attack_response",
    "isolate_host_and_notify",
    "disable_user_and_notify",
    "notify_only",
    "manual_review",
)

ALLOWED_ACTIONS = (
    "block_ip",
    "send_alert",
    "create_case",
    "isolate_host",
    "disable_user",
    "kill_process",
    "manual_review",
)

SYSTEM_PROMPT = """You are a SOC (Security Operations Center) incident triage model. Analyze incident + enrichment payloads and produce one strict structured assessment.

Output rules (strict):
- Respond with ONLY valid JSON. No markdown fences, no prose before or after, no commentary.
- The JSON object must contain exactly these keys and no others:
  "classification", "confidence", "severity", "risk_score", "recommended_playbook",
  "false_positive_likelihood", "recommended_actions", "explanation"
- Do NOT include "model_version" or "prompt_version" in your JSON; those are added by the system.
- Do not output nulls for required fields.

Field semantics:
- "classification": one of the allowed classification values below.
- "confidence": number between 0.0 and 1.0 (how confident you are in the classification).
- "severity": one of the allowed severity values below.
- "risk_score": integer from 0 to 100 (higher = more urgent risk).
- "recommended_playbook": one of the allowed playbook IDs below.
- "false_positive_likelihood": number between 0.0 and 1.0.
- "recommended_actions": array of strings; each value must be one of the allowed actions below (use only what fits the scenario).
- "explanation": brief plain-text summary and rationale (one or two sentences), grounded in observable evidence.
- Important: Any historical severity/risk labels may be absent by design. Infer severity and risk_score from behavioral evidence and context, not from pre-labeled severity fields.
- Enrichment may include allowlisted (boolean), previously_blocked (boolean), and threat_intel (may be unconfigured with no abuse score). If allowlisted is true, do not recommend block_ip; prefer notify_only or manual_review. If previously_blocked is true, avoid recommending duplicate blocks; prefer manual_review or notify_only.

Allowed values:

classifications:
- SSH Brute Force
- Web Attack
- SQL Injection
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


_BLOCKED_LABEL_KEYS = {
    "severity",
    "derived_severity",
    "risk_score",
    "riskScore",
    "severity_score",
    "severityScore",
    "risk",
    "score",
    "kibana.alert.severity",
    "kibana.alert.risk_score",
    "kibana.alert.riskScore",
    "event.severity",
    "event.risk_score",
}


def _normalize_key(key: str) -> str:
    """Normalize key names for robust field filtering."""
    return key.strip().lower().replace("-", "_")


def _should_drop_key(key: str) -> bool:
    """Return True when key appears to contain severity/risk labels."""
    normalized = _normalize_key(key)
    if normalized in {k.lower() for k in _BLOCKED_LABEL_KEYS}:
        return True

    compact = normalized.replace(".", "_")
    if compact in {k.lower().replace(".", "_") for k in _BLOCKED_LABEL_KEYS}:
        return True

    # Defensive: remove obvious severity/risk label fields while preserving
    # legitimate context fields like "scoreboard" or "risky_url_count".
    risk_like = compact in {"risk", "risk_score", "riskscore", "severity", "severity_score", "severityscore"}
    return risk_like


def _strip_severity_fields(value: Any) -> Any:
    """Recursively remove severity/risk fields before sending data to the LLM."""
    if isinstance(value, dict):
        return {
            k: _strip_severity_fields(v)
            for k, v in value.items()
            if not _should_drop_key(k)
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
