"""
Pull SQL Injection alerts from Elasticsearch.
Stores normalized alerts locally in SQLite under app/storage/sql_inject/.

This module is a thin facade over app.collectors; prefer app.collectors.registry.get("sql_inject").
"""
from pathlib import Path

from elasticsearch import Elasticsearch

from common import STORAGE_BASE
from app.collectors.registry import get
from app.collectors.threshold_collector import (
    SQL_INJECTION_RULE_NAMES,
    normalize_sql_inject_alert,
)

STORAGE_DIR = STORAGE_BASE / "sql_inject"
DB_PATH = STORAGE_DIR / "sql_inject_alerts.db"
EXPORT_DIR = STORAGE_DIR / "exports"


def run_once(es: Elasticsearch) -> int:
    """Fetch SQL Injection alerts, deduplicate, normalize, store. Returns newly stored count."""
    return get("sql_inject").run_once(es)


def delete_older_than(days: int) -> None:
    """Delete alerts (and any empty incidents) older than N days."""
    get("sql_inject").delete_older_than(days)


def list_incidents(limit: int = 20) -> list[dict]:
    """Return a small list of recent incidents for quick inspection."""
    return get("sql_inject").list_incidents(limit)


def list_recent_alerts(limit: int = 20) -> list[dict]:
    """Return a small list of recent alerts for quick inspection."""
    return get("sql_inject").list_recent_alerts(limit)


def export_incident(incident_id: int, include_raw: bool = False) -> Path:
    """
    Export one incident into a compact JSON bundle for downstream LLM usage.
    Writes to app/storage/sql_inject/exports/incident_<id>/incident_<id>.json and returns the path.
    """
    return get("sql_inject").export_incident(incident_id, include_raw)
