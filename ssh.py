"""
Pull SSH Authentication alerts from Elasticsearch.
Stores normalized alerts locally in SQLite under app/storage/ssh/.
"""
import os
import json
import time
import sqlite3
import argparse
from pathlib import Path
from datetime import datetime, timezone, timedelta

from elasticsearch import Elasticsearch

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass  # run without .env if python-dotenv not installed

# --- Config ---
STORAGE_DIR = Path(__file__).resolve().parent / "app" / "storage"
SSH_STORAGE_DIR = STORAGE_DIR / "ssh"
DB_PATH = SSH_STORAGE_DIR / "ssh_alerts.db"
POLL_INTERVAL_SEC = 30
TIME_WINDOW = "now-5m"

# Rule names that indicate SSH authentication attacks (from Kibana)
SSH_AUTH_RULE_NAMES = ("SSH Authentication", "SSH Brute Force Detection")

# Incident grouping: group by source_ip; new incident if gap > 1 hour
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
        # Handles 'Z' timezone
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None


def _iso_utc(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def normalize_ssh_auth_alert(raw: dict) -> dict:
    """
    Normalize a raw Kibana alert _source for SSH Authentication to a minimal schema
    (no Kibana internals) for downstream pipeline (enrichment, LLM, policy, remediation).
    """
    # Kibana stores nested blobs under these top-level keys.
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

    def classify_attack(event_count, threshold):
        if not event_count or not threshold:
            return "unknown"
        return "brute_force" if event_count >= threshold * 5 else "suspicious_auth_activity"

    return {
        "alert_id": _get(raw, "kibana.alert.uuid", default=""),
        "attack_type": classify_attack(count, threshold_value),

        "source_ip": _get(raw, "source.ip") or (raw.get("source") or {}).get("ip"),

        # Core
        "severity": _get(raw, "kibana.alert.severity"),
        "derived_severity": compute_severity(count, threshold_value),
        "risk_score": _get(raw, "kibana.alert.risk_score"),
        "status": _get(raw, "kibana.alert.workflow_status", default="open"),

        # Detection
        "rule_name": _get(raw, "kibana.alert.rule.name"),
        "rule_query": rule_params.get("query"),

        # Aggregation
        "event_count": count,
        "threshold": threshold_value,
        "aggregation_field": (threshold_result.get("terms") or [{}])[0].get("field"),

        # Time
        "first_seen": threshold_result.get("from") or _get(raw, "kibana.alert.original_time"),
        "last_seen": _get(raw, "kibana.alert.last_detected"),
        "created_at": _get(raw, "@timestamp"),

        # Context
        "reason": _get(raw, "kibana.alert.reason"),

        # Future enrichment hooks
        "ip_reputation": None,
        "geo_location": None,
    }

def get_db() -> sqlite3.Connection:
    SSH_STORAGE_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    conn.executescript(SCHEMA_SQL)
    conn.commit()
    return conn


def get_or_create_incident_id(
    conn: sqlite3.Connection, source_ip: str, alert_time: datetime
) -> int:
    """
    Group by source_ip; attach to most recent incident if last_seen within INCIDENT_GAP,
    else create a new incident.
    """
    last_seen_min = alert_time - INCIDENT_GAP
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
        # Update incident last_seen (and keep earliest first_seen)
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


def insert_alert(conn: sqlite3.Connection, normalized: dict, raw: dict) -> bool:
    """
    Insert a normalized alert + raw JSON.
    Returns True if inserted, False if duplicate (already exists).
    """
    alert_id = normalized.get("alert_id") or ""
    if not alert_id:
        return False

    source_ip = normalized.get("source_ip") or ""
    created_at_dt = _parse_iso(normalized.get("created_at"))
    # Fallback to last_seen / @timestamp if created_at missing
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
        # Duplicate alert_id
        return False


def fetch_ssh_auth_alerts(es: Elasticsearch, time_window: str = TIME_WINDOW) -> list:
    """Query Elastic for alerts in the time window that match SSH auth rule names."""
    query = {
        "query": {
            "bool": {
                "filter": [
                    {"range": {"@timestamp": {"gte": time_window}}},
                    {
                        "terms": {
                            "kibana.alert.rule.name": list(SSH_AUTH_RULE_NAMES),
                        }
                    },
                ]
            }
        },
        "sort": [{"@timestamp": "asc"}],
        "size": 500,
    }
    response = es.search(index=".alerts-security.alerts-*", body=query)
    return response.get("hits", {}).get("hits", [])


def run_once(es: Elasticsearch) -> int:
    """
    Fetch SSH auth alerts in time window, deduplicate, normalize, store.
    Returns number of newly stored alerts.
    """
    hits = fetch_ssh_auth_alerts(es, TIME_WINDOW)
    inserted = 0
    with get_db() as conn:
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


def main():
    """Time-window polling loop: every POLL_INTERVAL_SEC, fetch and store new SSH auth alerts."""
    es = get_es_client()
    print(f"Polling every {POLL_INTERVAL_SEC}s, time window: {TIME_WINDOW}")
    print(f"SQLite DB: {DB_PATH}")
    print("Ctrl+C to stop.\n")
    while True:
        try:
            n = run_once(es)
            if n > 0:
                print(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] Stored {n} new SSH auth alert(s).")
        except Exception as e:
            print(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] Error: {e}")
        time.sleep(POLL_INTERVAL_SEC)


def delete_older_than(days: int) -> None:
    """Delete alerts (and any empty incidents) older than N days."""
    cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    cutoff_iso = _iso_utc(cutoff)
    with get_db() as conn:
        conn.execute("DELETE FROM alerts WHERE created_at < ?", (cutoff_iso,))
        # Remove incidents that no longer have alerts
        conn.execute(
            """
            DELETE FROM incidents
            WHERE id NOT IN (SELECT DISTINCT incident_id FROM alerts WHERE incident_id IS NOT NULL)
            """
        )
        conn.commit()


def _query_list(sql: str, params: tuple) -> list[dict]:
    with get_db() as conn:
        return [dict(r) for r in conn.execute(sql, params).fetchall()]


def list_incidents(limit: int = 20) -> list[dict]:
    """Return a small list of recent incidents for quick inspection."""
    if limit <= 0:
        return _query_list(
            """
            SELECT
              i.id,
              i.source_ip,
              i.first_seen,
              i.last_seen,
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
          i.id,
          i.source_ip,
          i.first_seen,
          i.last_seen,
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
          alert_id,
          incident_id,
          source_ip,
          rule_name,
          attack_type,
          severity,
          derived_severity,
          event_count,
          threshold,
          created_at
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
    export_dir = SSH_STORAGE_DIR / "exports"
    export_dir.mkdir(parents=True, exist_ok=True)
    out_path = export_dir / f"incident_{incident_id}.json"

    def fetch_one_event(
        source_ip: str,
        start_ts: str | None,
        end_ts: str | None,
        *,
        sort_order: str = "desc",
        prefer_ts: str | None = None,
    ) -> dict | None:
        """
        Fetch one raw log event from logs-* for this incident window (system.auth failures by source.ip).
        If prefer_ts is provided, search around that time inside the window.
        """
        if not source_ip or not start_ts or not end_ts:
            return None
        es = get_es_client()

        time_filter = {"range": {"@timestamp": {"gte": start_ts, "lte": end_ts}}}
        if prefer_ts:
            # Narrow to "middle-ish" by starting at prefer_ts (still bounded by end_ts)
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

    with get_db() as conn:
        inc = conn.execute(
            """
            SELECT id, source_ip, first_seen, last_seen
            FROM incidents
            WHERE id = ?
            """,
            (incident_id,),
        ).fetchone()
        if not inc:
            raise SystemExit(f"Incident {incident_id} not found.")

        rows = conn.execute(
            """
            SELECT
              alert_id,
              rule_name,
              attack_type,
              source_ip,
              severity,
              derived_severity,
              risk_score,
              status,
              rule_query,
              event_count,
              threshold,
              aggregation_field,
              first_seen,
              last_seen,
              created_at,
              reason,
              ip_reputation,
              geo_location,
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

        # Incident-level metrics
        total_event_count = sum((a.get("event_count") or 0) for a in alerts_out)
        start_dt = _parse_iso(inc["first_seen"])
        end_dt = _parse_iso(inc["last_seen"])
        duration_sec = 0
        if start_dt and end_dt and end_dt >= start_dt:
            duration_sec = int((end_dt - start_dt).total_seconds())
        duration_min = duration_sec / 60 if duration_sec else 0
        attempts_per_minute = (total_event_count / duration_min) if duration_min else None

        # Add 3 representative raw log events for this incident (for LLM evidence).
        sample_events = [None, None, None]  # first, middle, last
        try:
            first = fetch_one_event(
                source_ip=inc["source_ip"],
                start_ts=inc["first_seen"],
                end_ts=inc["last_seen"],
                sort_order="asc",
            )
            last = fetch_one_event(
                source_ip=inc["source_ip"],
                start_ts=inc["first_seen"],
                end_ts=inc["last_seen"],
                sort_order="desc",
            )
            mid_ts = None
            if start_dt and end_dt and end_dt >= start_dt:
                mid_ts = _iso_utc(start_dt + (end_dt - start_dt) / 2)
            middle = fetch_one_event(
                source_ip=inc["source_ip"],
                start_ts=inc["first_seen"],
                end_ts=inc["last_seen"],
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


def _build_cli() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="ssh.py", add_help=True)
    p.add_argument("--once", action="store_true", help="Run one poll and exit")
    p.add_argument(
        "--list-incidents",
        nargs="?",
        const="20",
        help='List latest N incidents (default 20) or "all"',
    )
    p.add_argument("--list-alerts", type=int, nargs="?", const=20, help="List latest N alerts (default 20)")
    p.add_argument("--export-incident", help='Export one incident id, or "all"')
    p.add_argument("--include-raw", action="store_true", help="Include raw JSON in incident export")
    p.add_argument("--del", dest="delete_days", type=int, help="Delete alerts older than N days")
    return p


if __name__ == "__main__":
    args = _build_cli().parse_args()

    if args.delete_days is not None:
        delete_older_than(args.delete_days)
        print(f"Deleted alerts older than {args.delete_days} days.")
    elif args.list_incidents is not None:
        val = str(args.list_incidents).strip().lower()
        limit = 0 if val == "all" else int(val)
        print(json.dumps(list_incidents(limit=limit), indent=2))
    elif args.list_alerts is not None:
        print(json.dumps(list_recent_alerts(limit=args.list_alerts), indent=2))
    elif args.export_incident is not None:
        val = str(args.export_incident).strip().lower()
        if val == "all":
            incidents = list_incidents(limit=0)
            for inc in incidents:
                out = export_incident(int(inc["id"]), include_raw=args.include_raw)
                print(f"Exported incident {inc['id']} to: {out}")
        else:
            incident_id = int(val)
            out = export_incident(incident_id, include_raw=args.include_raw)
            print(f"Exported incident {incident_id} to: {out}")
    elif args.once:
        n = run_once(get_es_client())
        print(f"Stored {n} new SSH auth alert(s).")
    else:
        main()
