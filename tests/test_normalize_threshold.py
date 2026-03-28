"""Normalized alert DTO fields from threshold normalizers."""

from common import normalize_threshold_alert
from app.collectors.threshold_collector import normalize_ssh_auth_alert, normalize_sql_inject_alert


def _minimal_threshold_raw() -> dict:
    return {
        "kibana.alert.uuid": "test-uuid-1",
        "source": {"ip": "10.0.0.1"},
        "kibana.alert.threshold_result": {
            "count": 50,
            "terms": [{"field": "source.ip"}],
            "from": "2020-01-01T00:00:00.000Z",
        },
        "kibana.alert.rule.parameters": {"threshold": {"value": 10}, "query": "event.dataset: apache.access"},
        "kibana.alert.rule.name": "SQL Injection",
        "@timestamp": "2020-01-01T01:00:00.000Z",
        "kibana.alert.severity": "high",
        "kibana.alert.workflow_status": "open",
        "kibana.alert.last_detected": "2020-01-01T01:00:00.000Z",
        "kibana.alert.reason": "threshold crossed",
    }


def test_normalize_threshold_includes_rule_kind_and_optional_collector_id():
    raw = _minimal_threshold_raw()

    def classify(c, t):
        return "test_attack"

    out = normalize_threshold_alert(
        raw, classify, rule_kind="threshold", collector_id="my_collector"
    )
    assert out["rule_kind"] == "threshold"
    assert out["collector_id"] == "my_collector"
    assert out["source_ip"] == "10.0.0.1"
    assert out["event_count"] == 50
    assert out["threshold"] == 10


def test_normalize_ssh_auth_alert_sets_collector_id():
    raw = _minimal_threshold_raw()
    raw["kibana.alert.rule.name"] = "SSH Authentication"
    out = normalize_ssh_auth_alert(raw)
    assert out["rule_kind"] == "threshold"
    assert out["collector_id"] == "ssh"
    assert out["attack_type"] in ("brute_force", "suspicious_auth_activity")


def test_normalize_sql_inject_alert_sets_collector_id():
    raw = _minimal_threshold_raw()
    out = normalize_sql_inject_alert(raw)
    assert out["rule_kind"] == "threshold"
    assert out["collector_id"] == "sql_inject"
