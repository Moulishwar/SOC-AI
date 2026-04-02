"""Collector protocol — every registered plugin implements this surface."""

from __future__ import annotations

from pathlib import Path
from typing import Protocol

from elasticsearch import Elasticsearch


class Collector(Protocol):
    """Fetch alerts from Elastic, persist locally, list/export for CLI and LLM."""

    @property
    def id(self) -> str:
        """Stable id used by CLI and registry (e.g. ssh, sql_inject)."""
        ...

    def run_once(self, es: Elasticsearch) -> int:
        """Poll once; return count of newly stored alerts."""
        ...

    def delete_older_than(self, days: int) -> None:
        ...

    def list_incidents(self, limit: int = 20) -> list[dict]:
        ...

    def list_recent_alerts(self, limit: int = 20) -> list[dict]:
        ...

    def export_incident(self, incident_id: int, include_raw: bool = False) -> Path:
        ...
