"""Build incident export JSON bundles (shared by threshold collectors)."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable
from pathlib import Path

from common import _parse_iso, _iso_utc


def write_incident_export(
    *,
    conn: sqlite3.Connection,
    incident_id: int,
    include_raw: bool,
    out_path: Path,
    fetch_one_event: Callable[..., dict | None],
) -> Path:
    """
    Query incident + alerts, attach sample log events, write JSON bundle to ``out_path``.
    """
    out_path.parent.mkdir(parents=True, exist_ok=True)

    inc = conn.execute(
        "SELECT id, source_ip, first_seen, last_seen FROM incidents WHERE id = ?",
        (incident_id,),
    ).fetchone()
    if not inc:
        raise SystemExit(f"Incident {incident_id} not found.")

    rows = conn.execute(
        """
        SELECT
          alert_id, rule_name, attack_type, source_ip, severity, derived_severity,
          risk_score, status, rule_query, event_count, threshold, aggregation_field,
          first_seen, last_seen, created_at, reason, ip_reputation, geo_location,
          raw_json
        FROM alerts
        WHERE incident_id = ?
        ORDER BY created_at ASC
        """,
        (incident_id,),
    ).fetchall()

    alerts_out: list[dict] = []
    for r in rows:
        d = dict(r)
        raw_json = d.pop("raw_json", None)
        if include_raw and raw_json:
            try:
                d["raw"] = json.loads(raw_json)
            except json.JSONDecodeError:
                d["raw"] = raw_json
        alerts_out.append(d)

    total_event_count = sum((a.get("event_count") or 0) for a in alerts_out)
    start_dt = _parse_iso(inc["first_seen"])
    end_dt = _parse_iso(inc["last_seen"])
    duration_sec = 0
    if start_dt and end_dt and end_dt >= start_dt:
        duration_sec = int((end_dt - start_dt).total_seconds())
    duration_min = duration_sec / 60 if duration_sec else 0
    attempts_per_minute = (total_event_count / duration_min) if duration_min else None

    search_start = min((a.get("first_seen") for a in alerts_out if a.get("first_seen")), default=None)
    search_end = max((a.get("last_seen") for a in alerts_out if a.get("last_seen")), default=None)
    if not search_start or not search_end:
        search_start, search_end = inc["first_seen"], inc["last_seen"]

    sample_events = [None, None, None]
    try:
        first = fetch_one_event(
            source_ip=inc["source_ip"],
            start_ts=search_start,
            end_ts=search_end,
            sort_order="asc",
        )
        last = fetch_one_event(
            source_ip=inc["source_ip"],
            start_ts=search_start,
            end_ts=search_end,
            sort_order="desc",
        )
        search_start_dt = _parse_iso(search_start)
        search_end_dt = _parse_iso(search_end)
        mid_ts = None
        if search_start_dt and search_end_dt and search_end_dt >= search_start_dt:
            mid_ts = _iso_utc(search_start_dt + (search_end_dt - search_start_dt) / 2)
        middle = fetch_one_event(
            source_ip=inc["source_ip"],
            start_ts=search_start,
            end_ts=search_end,
            sort_order="asc",
            prefer_ts=mid_ts,
        )
        sample_events = [first, middle, last]
    except Exception:
        sample_events = [None, None, None]

    bundle = {
        "incident": {
            **dict(inc),
            "total_event_count": total_event_count,
            "attack_duration_seconds": duration_sec,
            "attempts_per_minute": attempts_per_minute,
        },
        "alert_count": len(alerts_out),
        "alerts": alerts_out,
        "sample_events": sample_events,
    }

    out_path.write_text(json.dumps(bundle, indent=2), encoding="utf-8")
    return out_path
