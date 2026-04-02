"""
Normalized alert contract for all collectors.

Future normalizers (EQL, custom query rules) must populate the same logical fields;
optional fields may be absent when not applicable (e.g. no threshold for EQL-only alerts).
"""

from __future__ import annotations

from typing import Literal, TypedDict

RuleKind = Literal["threshold", "eql", "query", "unknown"]


class NormalizedAlert(TypedDict, total=False):
    """Canonical shape for alert dicts passed to insert_alert and downstream tooling."""

    alert_id: str
    rule_name: str | None
    attack_type: str | None
    source_ip: str | None
    severity: str | None
    derived_severity: str | None
    risk_score: int | None
    status: str | None
    rule_query: str | None
    event_count: int | None
    threshold: int | None
    aggregation_field: str | None
    first_seen: str | None
    last_seen: str | None
    created_at: str | None
    reason: str | None
    ip_reputation: str | None
    geo_location: str | None
    # Discriminator + provenance (not persisted in SQLite in this phase; safe for insert_alert)
    rule_kind: RuleKind
    collector_id: str
