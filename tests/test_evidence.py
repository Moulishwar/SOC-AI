"""Evidence builder."""

from app.ai.evidence import build_evidence


def test_build_evidence_shape():
    inc = {"id": 1, "source_ip": "8.8.8.8"}
    alerts = [{"alert_id": "a"}]
    base = {
        "allowlisted": False,
        "previously_blocked": False,
        "threat_intel": {},
        "alert_count": 1,
        "alerts": alerts,
        "sample_events": [],
    }
    i2, e2 = build_evidence(inc, alerts, base)
    assert i2["source_ip"] == "8.8.8.8"
    assert e2["alert_rows"] == 1
    assert e2["source_ip"] == "8.8.8.8"
