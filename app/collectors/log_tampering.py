"""
Log tampering (Kibana custom query rule): parse targeted service from process args, normalize for SQLite.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from common import _get

LOG_TAMPERING_RULE_NAMES = ("Log tampering",)

# Matches Kibana rule: rsyslog, elastic-agent, auditd, auditbeat
KNOWN_LOG_SERVICES = frozenset(
    {
        "elastic-agent",
        "rsyslog",
        "auditd",
        "auditbeat",
    }
)

_SYSTEMCTL_ACTIONS = frozenset({"stop", "disable", "mask", "kill"})


def _strip_unit_suffix(token: str) -> str:
    t = token.strip()
    if t.endswith(".service"):
        t = t[: -len(".service")]
    return t


def _normalize_unit_token(token: str) -> str | None:
    base = _strip_unit_suffix(token)
    if base in KNOWN_LOG_SERVICES:
        return base
    return None


def _tokens_from_args(args: Any) -> list[str]:
    if not isinstance(args, list):
        return []
    return [str(x) for x in args]


def _scan_args_for_target(tokens: list[str]) -> str | None:
    """Find systemctl ... (stop|disable|mask|kill) ... <known unit>."""
    i = 0
    while i < len(tokens):
        t = tokens[i]
        if t == "systemctl" or t.endswith("/systemctl"):
            rest = tokens[i + 1 :]
            j = 0
            while j < len(rest) and rest[j].startswith("-"):
                j += 1
            if j < len(rest) and rest[j] in _SYSTEMCTL_ACTIONS:
                k = j + 1
                while k < len(rest) and rest[k].startswith("-"):
                    k += 1
                if k < len(rest):
                    hit = _normalize_unit_token(rest[k])
                    if hit:
                        return hit
            elif j < len(rest):
                sub = rest[j]
                if sub in _SYSTEMCTL_ACTIONS and j + 1 < len(rest):
                    hit = _normalize_unit_token(rest[j + 1])
                    if hit:
                        return hit
        i += 1
    return None


def _scan_title_for_target(title: str | None) -> str | None:
    if not title or not isinstance(title, str):
        return None
    parts = re.split(r"\s+", title.strip())
    return _scan_args_for_target(parts)


def extract_target_service(raw: dict) -> str | None:
    """
    Deterministically infer which logging-related unit was targeted (elastic-agent, rsyslog, etc.).
    Uses process.args, process.group_leader.args, process.title, process.group_leader.title.
    """
    proc = raw.get("process") if isinstance(raw.get("process"), dict) else {}
    for key in ("args", "title"):
        v = proc.get(key)
        if key == "args":
            hit = _scan_args_for_target(_tokens_from_args(v))
        else:
            hit = _scan_title_for_target(v) if isinstance(v, str) else None
        if hit:
            return hit

    gl = proc.get("group_leader") if isinstance(proc.get("group_leader"), dict) else {}
    for key in ("args", "title"):
        v = gl.get(key)
        if key == "args":
            hit = _scan_args_for_target(_tokens_from_args(v))
        else:
            hit = _scan_title_for_target(v) if isinstance(v, str) else None
        if hit:
            return hit

    return None


def _first_ipv4_from_host(raw: dict) -> str | None:
    host = raw.get("host") if isinstance(raw.get("host"), dict) else {}
    ips = host.get("ip")
    if isinstance(ips, list):
        for x in ips:
            try:
                ipaddress.IPv4Address(str(x).strip())
                return str(x).strip()
            except ValueError:
                continue
    return None


def _incident_source_key(raw: dict) -> str:
    """Group incidents by victim host: prefer first IPv4, else hostname, else placeholder."""
    ip = _first_ipv4_from_host(raw)
    if ip:
        return ip
    host = raw.get("host") if isinstance(raw.get("host"), dict) else {}
    name = host.get("hostname") or host.get("name")
    if isinstance(name, str) and name.strip():
        return name.strip()
    return "unknown-host"


def _derived_severity_from_alert(raw: dict) -> str:
    """No threshold ratio for query rules; map from Kibana severity / risk."""
    sev = (_get(raw, "kibana.alert.severity", default="") or "").lower()
    if sev in ("critical", "high", "medium", "low"):
        return sev
    rs = _get(raw, "kibana.alert.risk_score", default=None)
    try:
        r = int(rs) if rs is not None else 0
    except (TypeError, ValueError):
        r = 0
    if r >= 90:
        return "critical"
    if r >= 70:
        return "high"
    if r >= 40:
        return "medium"
    if r >= 1:
        return "low"
    return "unknown"


def normalize_log_tampering_alert(raw: dict) -> dict:
    """
    Normalize a Kibana alert _source for the custom query rule ``Log tampering``.
    """
    target = extract_target_service(raw)
    attack = f"log_tampering:{target}" if target else "log_tampering:unknown"

    rule_params = raw.get("kibana.alert.rule.parameters") or {}

    out = {
        "alert_id": _get(raw, "kibana.alert.uuid", default=""),
        "attack_type": attack,
        "source_ip": _incident_source_key(raw),
        "severity": _get(raw, "kibana.alert.severity"),
        "derived_severity": _derived_severity_from_alert(raw),
        "risk_score": _get(raw, "kibana.alert.risk_score"),
        "status": _get(raw, "kibana.alert.workflow_status", default="open"),
        "rule_name": _get(raw, "kibana.alert.rule.name"),
        "rule_query": rule_params.get("query"),
        "event_count": None,
        "threshold": None,
        "aggregation_field": None,
        "first_seen": _get(raw, "kibana.alert.original_time")
        or _get(raw, "kibana.alert.start"),
        "last_seen": _get(raw, "kibana.alert.last_detected"),
        "created_at": _get(raw, "@timestamp"),
        "reason": _get(raw, "kibana.alert.reason"),
        "ip_reputation": None,
        "geo_location": None,
        "rule_kind": "query",
        "collector_id": "log_tampering",
    }
    return out
