"""
Pull SSH Authentication alerts from Elasticsearch.
Stores normalized alerts locally in SQLite under app/storage/ssh/.

This module is a thin facade over app.collectors; prefer app.collectors.registry.get("ssh").
"""
from pathlib import Path

from elasticsearch import Elasticsearch

from common import STORAGE_BASE
from app.collectors.registry import get
from app.collectors.threshold_collector import (
    SSH_AUTH_RULE_NAMES,
    normalize_ssh_auth_alert,
)

STORAGE_DIR = STORAGE_BASE / "ssh"
DB_PATH = STORAGE_DIR / "ssh_alerts.db"
EXPORT_DIR = STORAGE_DIR / "exports"


def run_once(es: Elasticsearch) -> int:
    """Fetch SSH auth alerts, deduplicate, normalize, store. Returns newly stored count."""
    return get("ssh").run_once(es)


def delete_older_than(days: int) -> None:
    """Delete alerts (and any empty incidents) older than N days."""
    get("ssh").delete_older_than(days)


def list_incidents(limit: int = 20) -> list[dict]:
    """Return a small list of recent incidents for quick inspection."""
    return get("ssh").list_incidents(limit)


def list_recent_alerts(limit: int = 20) -> list[dict]:
    """Return a small list of recent alerts for quick inspection."""
    return get("ssh").list_recent_alerts(limit)


def export_incident(incident_id: int, include_raw: bool = False) -> Path:
    """
    Export one incident into a compact JSON bundle for downstream LLM usage.
    Writes to app/storage/ssh/exports/incident_<id>/incident_<id>.json and returns the path.
    """
    return get("ssh").export_incident(incident_id, include_raw)
