"""
Pull SSH Authentication alerts from Elasticsearch.
Stores normalized alerts locally in SQLite under app/storage/ssh/.
"""
import json
from pathlib import Path

from elasticsearch import Elasticsearch

from common import (
    STORAGE_BASE,
    TIME_WINDOW,
    get_es_client,
    get_db,
    get_or_create_incident_id,
    insert_alert,
    normalize_threshold_alert,
    _get,
    _parse_iso,
    _iso_utc,
)

# --- Config ---
STORAGE_DIR = STORAGE_BASE / "ssh"
DB_PATH = STORAGE_DIR / "ssh_alerts.db"
EXPORT_DIR = STORAGE_DIR / "exports"

SSH_AUTH_RULE_NAMES = ("SSH Authentication", "SSH Brute Force Detection")


def _classify_attack(event_count: int | None, threshold: int | None) -> str:
    if not event_count or not threshold:
        return "unknown"
    return "brute_force" if event_count >= threshold * 5 else "suspicious_auth_activity"


def normalize_ssh_auth_alert(raw: dict) -> dict:
    """Normalize a raw Kibana alert _source for SSH Authentication."""
    return normalize_threshold_alert(raw, _classify_attack)


def _get_db():
    return get_db(STORAGE_DIR, "ssh_alerts.db")


def _fetch_alerts(es: Elasticsearch, time_window: str = TIME_WINDOW) -> list:
    """Query Elastic for alerts in the time window that match SSH auth rule names."""
    query = {
        "query": {
            "bool": {
                "filter": [
                    {"range": {"@timestamp": {"gte": time_window}}},
                    {"terms": {"kibana.alert.rule.name": list(SSH_AUTH_RULE_NAMES)}},
                ]
            }
        },
        "sort": [{"@timestamp": "asc"}],
        "size": 500,
    }
    response = es.search(index=".alerts-security.alerts-*", body=query)
    return response.get("hits", {}).get("hits", [])


def _fetch_one_event(
    source_ip: str,
    start_ts: str | None,
    end_ts: str | None,
    *,
    sort_order: str = "desc",
    prefer_ts: str | None = None,
) -> dict | None:
    """
    Fetch one raw log event from logs-* (system.auth failures by source.ip).
    """
    if not source_ip or not start_ts or not end_ts:
        return None
    es = get_es_client()

    time_filter = {"range": {"@timestamp": {"gte": start_ts, "lte": end_ts}}}
    if prefer_ts:
        time_filter = {"range": {"@timestamp": {"gte": prefer_ts, "lte": end_ts}}}

    q = {
        "query": {
            "bool": {
                "filter": [
                    time_filter,
                    {"term": {"source.ip": source_ip}},
                    {"term": {"event.dataset": "system.auth"}},
                    {"term": {"event.outcome": "failure"}},
                ]
            }
        },
        "sort": [{"@timestamp": sort_order}],
        "size": 1,
    }
    resp = es.search(index="logs-*", body=q)
    hits = resp.get("hits", {}).get("hits", [])
    if not hits:
        return None
    return hits[0].get("_source") or None


def run_once(es: Elasticsearch) -> int:
    """Fetch SSH auth alerts, deduplicate, normalize, store. Returns newly stored count."""
    hits = _fetch_alerts(es, TIME_WINDOW)
    inserted = 0
    with _get_db() as conn:
        for hit in hits:
            raw = hit.get("_source") or {}
            alert_id = _get(raw, "kibana.alert.uuid", default="")
            if not alert_id:
                continue
            normalized = normalize_ssh_auth_alert(raw)
            normalized["alert_id"] = alert_id
            if insert_alert(conn, normalized, raw):
                inserted += 1
    return inserted


def delete_older_than(days: int) -> None:
    """Delete alerts (and any empty incidents) older than N days."""
    from datetime import datetime, timezone, timedelta

    cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    cutoff_iso = _iso_utc(cutoff)
    with _get_db() as conn:
        conn.execute("DELETE FROM alerts WHERE created_at < ?", (cutoff_iso,))
        conn.execute(
            """
            DELETE FROM incidents
            WHERE id NOT IN (SELECT DISTINCT incident_id FROM alerts WHERE incident_id IS NOT NULL)
            """
        )
        conn.commit()


def _query_list(sql: str, params: tuple) -> list[dict]:
    with _get_db() as conn:
        return [dict(r) for r in conn.execute(sql, params).fetchall()]


def list_incidents(limit: int = 20) -> list[dict]:
    """Return a small list of recent incidents for quick inspection."""
    if limit <= 0:
        return _query_list(
            """
            SELECT
              i.id, i.source_ip, i.first_seen, i.last_seen,
              COUNT(a.alert_id) AS alert_count
            FROM incidents i
            LEFT JOIN alerts a ON a.incident_id = i.id
            GROUP BY i.id
            ORDER BY i.last_seen DESC
            """,
            (),
        )
    return _query_list(
        """
        SELECT
          i.id, i.source_ip, i.first_seen, i.last_seen,
          COUNT(a.alert_id) AS alert_count
        FROM incidents i
        LEFT JOIN alerts a ON a.incident_id = i.id
        GROUP BY i.id
        ORDER BY i.last_seen DESC
        LIMIT ?
        """,
        (limit,),
    )


def list_recent_alerts(limit: int = 20) -> list[dict]:
    """Return a small list of recent alerts for quick inspection."""
    return _query_list(
        """
        SELECT
          alert_id, incident_id, source_ip, rule_name, attack_type,
          severity, derived_severity, event_count, threshold, created_at
        FROM alerts
        ORDER BY inserted_at DESC
        LIMIT ?
        """,
        (limit,),
    )


def export_incident(incident_id: int, include_raw: bool = False) -> Path:
    """
    Export one incident into a compact JSON bundle for downstream LLM usage.
    Writes to app/storage/ssh/exports/incident_<id>.json and returns the path.
    """
    export_dir = EXPORT_DIR
    export_dir.mkdir(parents=True, exist_ok=True)
    out_path = export_dir / f"incident_{incident_id}.json"

    with _get_db() as conn:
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

        # Use alerts' first_seen/last_seen for sample event search (actual detection window),
        # not incident's (which can collapse to same timestamp for single-alert incidents)
        search_start = min((a.get("first_seen") for a in alerts_out if a.get("first_seen")), default=None)
        search_end = max((a.get("last_seen") for a in alerts_out if a.get("last_seen")), default=None)
        if not search_start or not search_end:
            search_start, search_end = inc["first_seen"], inc["last_seen"]

        sample_events = [None, None, None]
        try:
            first = _fetch_one_event(
                source_ip=inc["source_ip"],
                start_ts=search_start,
                end_ts=search_end,
                sort_order="asc",
            )
            last = _fetch_one_event(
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
            middle = _fetch_one_event(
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
