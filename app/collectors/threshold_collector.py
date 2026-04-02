"""
Concrete threshold-rule collector: shared list/delete/export + plugin-specific normalize and samples.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

from elasticsearch import Elasticsearch

from common import TIME_WINDOW, get_db, get_es_client, normalize_threshold_alert, _iso_utc
from app.collectors.export_bundle import write_incident_export
from app.collectors.log_tampering import LOG_TAMPERING_RULE_NAMES, normalize_log_tampering_alert
from app.remediation.remote_remediate import after_log_tampering_insert
from app.collectors.query import ThresholdTermsQuery
from app.collectors.runner import run_threshold_poll_once


class ThresholdCollector:
    """One SQLite DB + threshold terms query + sample-event fetch for exports."""

    def __init__(
        self,
        *,
        collector_id: str,
        storage_dir: Path,
        db_filename: str,
        export_dir: Path,
        rule_names: tuple[str, ...],
        classify_fn: Callable[[int | None, int | None], str] | None,
        fetch_sample_event: Callable[..., dict | None],
        custom_normalize_fn: Callable[[dict], dict] | None = None,
        after_insert: Callable[[dict, dict], None] | None = None,
    ) -> None:
        self._collector_id = collector_id
        self._storage_dir = storage_dir
        self._db_filename = db_filename
        self._export_dir = export_dir
        self._classify_fn = classify_fn
        self._custom_normalize_fn = custom_normalize_fn
        self._fetch_sample_event = fetch_sample_event
        self._after_insert = after_insert
        self._threshold_query = ThresholdTermsQuery(rule_names)

    @property
    def id(self) -> str:
        return self._collector_id

    def _normalize(self, raw: dict) -> dict:
        if self._custom_normalize_fn is not None:
            return self._custom_normalize_fn(raw)
        assert self._classify_fn is not None
        return normalize_threshold_alert(
            raw,
            self._classify_fn,
            rule_kind="threshold",
            collector_id=self._collector_id,
        )

    def _get_db(self) -> Any:
        return get_db(self._storage_dir, self._db_filename)

    def run_once(self, es: Elasticsearch) -> int:
        return run_threshold_poll_once(
            es,
            time_window=TIME_WINDOW,
            threshold_query=self._threshold_query,
            normalize_fn=self._normalize,
            connection_cm=self._get_db,
            after_insert=self._after_insert,
        )

    def delete_older_than(self, days: int) -> None:
        from datetime import datetime, timedelta, timezone

        cutoff = datetime.now(timezone.utc) - timedelta(days=days)
        cutoff_iso = _iso_utc(cutoff)
        with self._get_db() as conn:
            conn.execute("DELETE FROM alerts WHERE created_at < ?", (cutoff_iso,))
            conn.execute(
                """
                DELETE FROM incidents
                WHERE id NOT IN (SELECT DISTINCT incident_id FROM alerts WHERE incident_id IS NOT NULL)
                """
            )
            conn.commit()

    def _query_list(self, sql: str, params: tuple) -> list[dict]:
        with self._get_db() as conn:
            return [dict(r) for r in conn.execute(sql, params).fetchall()]

    def list_incidents(self, limit: int = 20) -> list[dict]:
        if limit <= 0:
            return self._query_list(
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
        return self._query_list(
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

    def list_recent_alerts(self, limit: int = 20) -> list[dict]:
        return self._query_list(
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

    def export_incident(self, incident_id: int, include_raw: bool = False) -> Path:
        stem = f"incident_{incident_id}"
        out_path = self._export_dir / stem / f"{stem}.json"
        with self._get_db() as conn:
            return write_incident_export(
                conn=conn,
                incident_id=incident_id,
                include_raw=include_raw,
                out_path=out_path,
                fetch_one_event=self._fetch_sample_event,
            )


def _fetch_ssh_sample_event(
    source_ip: str,
    start_ts: str | None,
    end_ts: str | None,
    *,
    sort_order: str = "desc",
    prefer_ts: str | None = None,
) -> dict | None:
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


def _fetch_sql_inject_sample_event(
    source_ip: str,
    start_ts: str | None,
    end_ts: str | None,
    *,
    sort_order: str = "desc",
    prefer_ts: str | None = None,
) -> dict | None:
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
                    {"term": {"event.dataset": "apache.access"}},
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


def _fetch_log_tampering_sample_event(
    source_ip: str,
    start_ts: str | None,
    end_ts: str | None,
    *,
    sort_order: str = "desc",
    prefer_ts: str | None = None,
) -> dict | None:
    """
    Fetch one underlying auditd process event for the affected host (source_ip is IPv4 or hostname).
    """
    if not source_ip or source_ip == "unknown-host" or not start_ts or not end_ts:
        return None
    es = get_es_client()
    time_filter = {"range": {"@timestamp": {"gte": start_ts, "lte": end_ts}}}
    if prefer_ts:
        time_filter = {"range": {"@timestamp": {"gte": prefer_ts, "lte": end_ts}}}
    host_filters: list[dict] = [
        {"term": {"host.ip": source_ip}},
        {"term": {"host.hostname": source_ip}},
    ]
    q = {
        "query": {
            "bool": {
                "filter": [
                    time_filter,
                    {"term": {"event.module": "auditd"}},
                ],
                "should": host_filters,
                "minimum_should_match": 1,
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


def _classify_ssh(event_count: int | None, threshold: int | None) -> str:
    if not event_count or not threshold:
        return "unknown"
    return "brute_force" if event_count >= threshold * 5 else "suspicious_auth_activity"


def _classify_sql_inject(event_count: int | None, threshold: int | None) -> str:
    if not event_count or not threshold:
        return "unknown"
    return "sql_injection" if event_count >= threshold * 5 else "suspicious_sql_activity"


def normalize_ssh_auth_alert(raw: dict) -> dict:
    """Normalize a raw Kibana alert _source for SSH Authentication."""
    return normalize_threshold_alert(
        raw, _classify_ssh, rule_kind="threshold", collector_id="ssh"
    )


def normalize_sql_inject_alert(raw: dict) -> dict:
    """Normalize a raw Kibana alert _source for SQL Injection."""
    return normalize_threshold_alert(
        raw, _classify_sql_inject, rule_kind="threshold", collector_id="sql_inject"
    )


SSH_AUTH_RULE_NAMES = ("SSH Authentication", "SSH Brute Force Detection")
SQL_INJECTION_RULE_NAMES = ("SQL Injection",)


def build_ssh_collector() -> ThresholdCollector:
    from common import STORAGE_BASE

    storage = STORAGE_BASE / "ssh"
    return ThresholdCollector(
        collector_id="ssh",
        storage_dir=storage,
        db_filename="ssh_alerts.db",
        export_dir=storage / "exports",
        rule_names=SSH_AUTH_RULE_NAMES,
        classify_fn=_classify_ssh,
        fetch_sample_event=_fetch_ssh_sample_event,
    )


def build_sql_inject_collector() -> ThresholdCollector:
    from common import STORAGE_BASE

    storage = STORAGE_BASE / "sql_inject"
    return ThresholdCollector(
        collector_id="sql_inject",
        storage_dir=storage,
        db_filename="sql_inject_alerts.db",
        export_dir=storage / "exports",
        rule_names=SQL_INJECTION_RULE_NAMES,
        classify_fn=_classify_sql_inject,
        fetch_sample_event=_fetch_sql_inject_sample_event,
    )


def build_log_tampering_collector() -> ThresholdCollector:
    from common import STORAGE_BASE

    storage = STORAGE_BASE / "log_tampering"
    return ThresholdCollector(
        collector_id="log_tampering",
        storage_dir=storage,
        db_filename="log_tampering_alerts.db",
        export_dir=storage / "exports",
        rule_names=LOG_TAMPERING_RULE_NAMES,
        classify_fn=None,
        fetch_sample_event=_fetch_log_tampering_sample_event,
        custom_normalize_fn=normalize_log_tampering_alert,
        after_insert=after_log_tampering_insert,
    )
