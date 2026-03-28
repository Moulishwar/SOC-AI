"""Blocklist writer and audit append."""

import json

from app.remediation.blocklist import add_ip_to_blocklist
from app.reporting.audit import append_audit_record


def test_add_ip_to_blocklist_idempotent(tmp_path):
    p = tmp_path / "blocklist.json"
    assert add_ip_to_blocklist("203.0.113.5", path=p) is True
    assert add_ip_to_blocklist("203.0.113.5", path=p) is False
    data = json.loads(p.read_text(encoding="utf-8"))
    assert "203.0.113.5" in data["blocked_ips"]
    assert data.get("updated_at")


def test_append_audit_record(tmp_path):
    log = tmp_path / "audit_log.jsonl"
    append_audit_record({"k": 1}, path=log)
    append_audit_record({"k": 2}, path=log)
    lines = log.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 2
    assert json.loads(lines[0])["k"] == 1
