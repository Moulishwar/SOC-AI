"""
Shared logic for security alert collectors (SSH, SQL Injection, etc.).
"""
import os
import json
import sqlite3
from pathlib import Path
from datetime import datetime, timezone, timedelta
from typing import Callable, Literal

from elasticsearch import Elasticsearch

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

# --- Config ---
STORAGE_BASE = Path(__file__).resolve().parent / "app" / "storage"
POLL_INTERVAL_SEC = 30
TIME_WINDOW = "now-5m"
INCIDENT_GAP = timedelta(hours=1)

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_ip TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_incidents_source_ip_last_seen
ON incidents (source_ip, last_seen);

CREATE TABLE IF NOT EXISTS alerts (
    alert_id TEXT PRIMARY KEY,
    incident_id INTEGER,
    rule_name TEXT,
    attack_type TEXT,
    source_ip TEXT,
    severity TEXT,
    derived_severity TEXT,
    risk_score INTEGER,
    status TEXT,
    rule_query TEXT,
    event_count INTEGER,
    threshold INTEGER,
    aggregation_field TEXT,
    first_seen TEXT,
    last_seen TEXT,
    created_at TEXT,
    reason TEXT,
    ip_reputation TEXT,
    geo_location TEXT,
    raw_json TEXT NOT NULL,
    inserted_at TEXT NOT NULL,
    FOREIGN KEY (incident_id) REFERENCES incidents(id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS idx_alerts_source_ip_created_at
ON alerts (source_ip, created_at);
"""


def get_es_client():
    """Build Elasticsearch client from env."""
    host = os.getenv("ELASTICSEARCH_HOST", "http://192.168.1.102:9200")
    user = os.getenv("ELASTICSEARCH_USER", "")
    password = os.getenv("ELASTICSEARCH_PASSWORD", "")
    url = os.getenv("ELASTICSEARCH_URL", "")
    if url:
        return Elasticsearch(url)
    if user and password:
        return Elasticsearch(host, basic_auth=(user, password))
    return Elasticsearch(host)


def _get(source: dict, *keys, default=None):
    """Get value from flat or nested dict (e.g. 'kibana.alert.severity' or nested)."""
    for key in keys:
        if key in source:
            return source[key]
        # try dotted
        parts = key.split(".")
        obj = source
        for p in parts:
            obj = obj.get(p) if isinstance(obj, dict) else None
            if obj is None:
                break
        if obj is not None:
            return obj
    return default


def _parse_iso(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None


def _iso_utc(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def get_db(storage_dir: Path, db_filename: str):
    """Create DB connection with shared schema. Ensures directory exists."""
    storage_dir.mkdir(parents=True, exist_ok=True)
    db_path = storage_dir / db_filename
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    conn.executescript(SCHEMA_SQL)
    conn.commit()
    return conn


def get_or_create_incident_id(
    conn: sqlite3.Connection,
    source_ip: str,
    alert_time: datetime,
    incident_gap: timedelta = INCIDENT_GAP,
) -> int:
    """
    Group by source_ip; attach to most recent incident if last_seen within incident_gap,
    else create a new incident.
    """
    last_seen_min = alert_time - incident_gap
    row = conn.execute(
        """
        SELECT id, first_seen, last_seen
        FROM incidents
        WHERE source_ip = ?
          AND last_seen >= ?
        ORDER BY last_seen DESC
        LIMIT 1
        """,
        (source_ip, _iso_utc(last_seen_min)),
    ).fetchone()

    if row:
        incident_id = int(row["id"])
        existing_first = _parse_iso(row["first_seen"])
        new_first = min(filter(None, [existing_first, alert_time]))
        conn.execute(
            """
            UPDATE incidents
            SET first_seen = ?, last_seen = ?
            WHERE id = ?
            """,
            (_iso_utc(new_first), _iso_utc(alert_time), incident_id),
        )
        return incident_id

    cur = conn.execute(
        """
        INSERT INTO incidents (source_ip, first_seen, last_seen)
        VALUES (?, ?, ?)
        """,
        (source_ip, _iso_utc(alert_time), _iso_utc(alert_time)),
    )
    return int(cur.lastrowid)


def insert_alert(
    conn: sqlite3.Connection,
    normalized: dict,
    raw: dict,
) -> bool:
    """
    Insert a normalized alert + raw JSON.
    Returns True if inserted, False if duplicate (already exists).
    """
    alert_id = normalized.get("alert_id") or ""
    if not alert_id:
        return False

    source_ip = normalized.get("source_ip") or ""
    created_at_dt = _parse_iso(normalized.get("created_at"))
    if created_at_dt is None:
        created_at_dt = _parse_iso(normalized.get("last_seen")) or datetime.now(timezone.utc)

    incident_id = None
    if source_ip:
        incident_id = get_or_create_incident_id(conn, source_ip, created_at_dt)

    inserted_at = _iso_utc(datetime.now(timezone.utc))
    try:
        conn.execute(
            """
            INSERT INTO alerts (
                alert_id, incident_id, rule_name, attack_type, source_ip,
                severity, derived_severity, risk_score, status, rule_query,
                event_count, threshold, aggregation_field,
                first_seen, last_seen, created_at,
                reason, ip_reputation, geo_location,
                raw_json, inserted_at
            )
            VALUES (
                ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?,
                ?, ?, ?,
                ?, ?, ?,
                ?, ?, ?,
                ?, ?
            )
            """,
            (
                alert_id,
                incident_id,
                normalized.get("rule_name"),
                normalized.get("attack_type"),
                source_ip,
                normalized.get("severity"),
                normalized.get("derived_severity"),
                normalized.get("risk_score"),
                normalized.get("status"),
                normalized.get("rule_query"),
                normalized.get("event_count"),
                normalized.get("threshold"),
                normalized.get("aggregation_field"),
                normalized.get("first_seen"),
                normalized.get("last_seen"),
                normalized.get("created_at"),
                normalized.get("reason"),
                normalized.get("ip_reputation"),
                normalized.get("geo_location"),
                json.dumps(raw, ensure_ascii=False),
                inserted_at,
            ),
        )
        conn.commit()
        return True
    except sqlite3.IntegrityError:
        return False


def normalize_threshold_alert(
    raw: dict,
    classify_fn: Callable[[int | None, int | None], str],
    *,
    rule_kind: Literal["threshold", "eql", "query", "unknown"] = "threshold",
    collector_id: str | None = None,
) -> dict:
    """
    Normalize a threshold-based Kibana alert to a minimal schema.
    classify_fn(event_count, threshold) -> attack_type string.
    """
    threshold_result = raw.get("kibana.alert.threshold_result") or {}
    rule_params = raw.get("kibana.alert.rule.parameters") or {}
    threshold_obj = rule_params.get("threshold") or {}

    count = threshold_result.get("count")
    threshold_value = threshold_obj.get("value")

    def compute_severity(event_count, threshold):
        if not event_count or not threshold:
            return "unknown"
        ratio = event_count / threshold
        return (
            "critical" if ratio >= 10 else
            "high" if ratio >= 5 else
            "medium" if ratio >= 2 else
            "low"
        )

    out = {
        "alert_id": _get(raw, "kibana.alert.uuid", default=""),
        "attack_type": classify_fn(count, threshold_value),
        "source_ip": _get(raw, "source.ip") or (raw.get("source") or {}).get("ip"),
        "severity": _get(raw, "kibana.alert.severity"),
        "derived_severity": compute_severity(count, threshold_value),
        "risk_score": _get(raw, "kibana.alert.risk_score"),
        "status": _get(raw, "kibana.alert.workflow_status", default="open"),
        "rule_name": _get(raw, "kibana.alert.rule.name"),
        "rule_query": rule_params.get("query"),
        "event_count": count,
        "threshold": threshold_value,
        "aggregation_field": (threshold_result.get("terms") or [{}])[0].get("field"),
        "first_seen": threshold_result.get("from") or _get(raw, "kibana.alert.original_time"),
        "last_seen": _get(raw, "kibana.alert.last_detected"),
        "created_at": _get(raw, "@timestamp"),
        "reason": _get(raw, "kibana.alert.reason"),
        "ip_reputation": None,
        "geo_location": None,
        "rule_kind": rule_kind,
    }
    if collector_id is not None:
        out["collector_id"] = collector_id
    return out
