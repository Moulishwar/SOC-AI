"""Log tampering: extract_target_service and normalize_log_tampering_alert."""

from app.collectors.log_tampering import (
    extract_target_service,
    normalize_log_tampering_alert,
)


def _sample_kibana_alert_source() -> dict:
    """Minimal shape from Kibana alert _source (Elastic auditd process event)."""
    return {
        "kibana.alert.uuid": "alert-uuid-1",
        "kibana.alert.severity": "low",
        "kibana.alert.risk_score": 21,
        "kibana.alert.workflow_status": "open",
        "kibana.alert.rule.name": "Log tampering",
        "kibana.alert.rule.parameters": {
            "query": 'event.category: "process" AND event.action: "executed"',
        },
        "kibana.alert.original_time": "2026-03-30T15:59:06.923Z",
        "kibana.alert.last_detected": "2026-03-30T15:59:18.926Z",
        "kibana.alert.reason": "process event with process sudo",
        "@timestamp": "2026-03-30T15:59:18.708Z",
        "host": {
            "hostname": "ubuntu",
            "ip": ["192.168.1.193", "fe80::e383:d020:bac6:189e"],
        },
        "process": {
            "args": ["sudo", "systemctl", "stop", "elastic-agent"],
            "title": "sudo systemctl stop elastic-agent",
            "group_leader": {
                "args": ["sudo", "systemctl", "stop", "elastic-agent"],
                "name": "sudo",
            },
        },
    }


def test_extract_target_service_elastic_agent():
    raw = _sample_kibana_alert_source()
    assert extract_target_service(raw) == "elastic-agent"


def test_extract_target_service_from_title_only():
    raw = {
        "process": {
            "title": "sudo systemctl mask rsyslog",
        }
    }
    assert extract_target_service(raw) == "rsyslog"


def test_extract_target_service_unknown():
    raw = {"process": {"args": ["systemctl", "stop", "nginx"]}}
    assert extract_target_service(raw) is None


def test_normalize_log_tampering_alert():
    raw = _sample_kibana_alert_source()
    out = normalize_log_tampering_alert(raw)
    assert out["collector_id"] == "log_tampering"
    assert out["rule_kind"] == "query"
    assert out["attack_type"] == "log_tampering:elastic-agent"
    assert out["source_ip"] == "192.168.1.193"
    assert out["event_count"] is None
    assert out["threshold"] is None
    assert out["derived_severity"] == "low"


def test_normalize_uses_hostname_when_no_ipv4():
    raw = _sample_kibana_alert_source()
    raw["host"] = {"hostname": "ubuntu", "ip": ["fe80::1"]}
    out = normalize_log_tampering_alert(raw)
    assert out["source_ip"] == "ubuntu"


def test_normalize_unknown_host():
    raw = _sample_kibana_alert_source()
    raw["host"] = {}
    out = normalize_log_tampering_alert(raw)
    assert out["source_ip"] == "unknown-host"
    assert out["attack_type"] == "log_tampering:elastic-agent"
