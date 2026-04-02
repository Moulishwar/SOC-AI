"""Shared poll loop for threshold-based collectors."""

from __future__ import annotations

import sqlite3
from collections.abc import Callable
from contextlib import AbstractContextManager

from elasticsearch import Elasticsearch

from common import _get, insert_alert
from app.collectors.query import ThresholdTermsQuery


def run_threshold_poll_once(
    es: Elasticsearch,
    *,
    time_window: str,
    threshold_query: ThresholdTermsQuery,
    normalize_fn: Callable[[dict], dict],
    connection_cm: Callable[[], AbstractContextManager[sqlite3.Connection]],
    after_insert: Callable[[dict, dict], None] | None = None,
) -> int:
    """
    Fetch hits, normalize, insert. ``connection_cm`` returns a DB connection context manager.

    If ``after_insert`` is set, it is called with ``(raw, normalized)`` only when a new row
    was inserted (not a duplicate alert_id).
    """
    hits = threshold_query.fetch_hits(es, time_window)
    inserted = 0
    with connection_cm() as conn:
        for hit in hits:
            raw = hit.get("_source") or {}
            alert_id = _get(raw, "kibana.alert.uuid", default="")
            if not alert_id:
                continue
            normalized = normalize_fn(raw)
            normalized["alert_id"] = alert_id
            if insert_alert(conn, normalized, raw):
                inserted += 1
                if after_insert is not None:
                    after_insert(raw, normalized)
    return inserted
