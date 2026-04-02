"""Enrichment gather + allowlist/blocklist files."""

import json

from app.enrichment.gather import gather_enrichment


def test_gather_merges_bundle_and_flags(tmp_path):
    allow = tmp_path / "allowlist.json"
    block = tmp_path / "blocklist.json"
    allow.write_text(json.dumps({"allowlisted_ips": ["10.0.0.1"]}), encoding="utf-8")
    block.write_text(json.dumps({"blocked_ips": [], "updated_at": None}), encoding="utf-8")

    bundle = {"alert_count": 2, "alerts": [{"x": 1}], "sample_events": []}
    out = gather_enrichment(
        "10.0.0.1",
        incident_bundle=bundle,
        allowlist_path=allow,
        blocklist_path=block,
    )
    assert out["allowlisted"] is True
    assert out["previously_blocked"] is False
    assert out["alert_count"] == 2
    assert out["threat_intel"]["note"] == "not_configured"


def test_gather_previously_blocked(tmp_path):
    allow = tmp_path / "allowlist.json"
    block = tmp_path / "blocklist.json"
    allow.write_text(json.dumps({"allowlisted_ips": []}), encoding="utf-8")
    block.write_text(json.dumps({"blocked_ips": ["192.168.1.1"], "updated_at": "x"}), encoding="utf-8")

    out = gather_enrichment(
        "192.168.1.1",
        incident_bundle={},
        allowlist_path=allow,
        blocklist_path=block,
    )
    assert out["previously_blocked"] is True
