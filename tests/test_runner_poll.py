"""Threshold poll loop with mocked Elasticsearch."""

import sqlite3
from unittest.mock import MagicMock

from common import SCHEMA_SQL
from app.collectors.runner import run_threshold_poll_once
from app.collectors.query import ThresholdTermsQuery
from app.collectors.threshold_collector import normalize_sql_inject_alert


def _shared_memory_db_cm(uri: str):
    """Return a callable suitable for ``connection_cm`` using a shared in-memory DB (see SQLite URI)."""

    def cm():
        conn = sqlite3.connect(uri, uri=True)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.executescript(SCHEMA_SQL)
        conn.commit()
        return conn

    return cm


def test_run_threshold_poll_once_inserts_when_new():
    raw = {
        "kibana.alert.uuid": "new-alert-id-xyz",
        "source": {"ip": "192.168.1.50"},
        "kibana.alert.threshold_result": {
            "count": 100,
            "terms": [{"field": "source.ip"}],
            "from": "2020-01-01T00:00:00.000Z",
        },
        "kibana.alert.rule.parameters": {"threshold": {"value": 10}, "query": "q"},
        "kibana.alert.rule.name": "SQL Injection",
        "@timestamp": "2020-01-01T01:00:00.000Z",
        "kibana.alert.severity": "high",
        "kibana.alert.workflow_status": "open",
        "kibana.alert.last_detected": "2020-01-01T01:00:00.000Z",
        "kibana.alert.reason": "r",
    }
    es = MagicMock()
    es.search.return_value = {"hits": {"hits": [{"_source": raw}]}}

    q = ThresholdTermsQuery(("SQL Injection",))
    uri = "file:runner_poll_test?mode=memory&cache=shared"
    connection_cm = _shared_memory_db_cm(uri)

    seen: list[tuple] = []

    def after_insert(raw, normalized):
        seen.append((raw.get("kibana.alert.uuid"), normalized.get("attack_type")))

    n = run_threshold_poll_once(
        es,
        time_window="now-5m",
        threshold_query=q,
        normalize_fn=normalize_sql_inject_alert,
        connection_cm=connection_cm,
        after_insert=after_insert,
    )
    assert n == 1
    assert len(seen) == 1
    assert seen[0][0] == "new-alert-id-xyz"

    # Same alert_id in the same shared DB: second poll inserts 0
    n2 = run_threshold_poll_once(
        es,
        time_window="now-5m",
        threshold_query=q,
        normalize_fn=normalize_sql_inject_alert,
        connection_cm=connection_cm,
        after_insert=after_insert,
    )
    assert n2 == 0
    assert len(seen) == 1
