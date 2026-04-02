"""
Elasticsearch query strategies for security alert collectors.

Threshold: filter by time window + kibana.alert.rule.name terms (Kibana threshold rules).
EQL: stub for future EQL / non-threshold rule polling (not implemented in this phase).
"""

from __future__ import annotations

from typing import Any

from elasticsearch import Elasticsearch


ALERTS_SECURITY_INDEX = ".alerts-security.alerts-*"


class ThresholdTermsQuery:
    """
    Query Kibana alert documents in the security alerts index by rule name(s).
    Used for threshold-type detection rules that write to .alerts-security.*.
    """

    def __init__(self, rule_names: tuple[str, ...], *, size: int = 500) -> None:
        self.rule_names = rule_names
        self.size = size

    def build_body(self, time_window: str) -> dict[str, Any]:
        """Return the search body (query + sort + size)."""
        return {
            "query": {
                "bool": {
                    "filter": [
                        {"range": {"@timestamp": {"gte": time_window}}},
                        {"terms": {"kibana.alert.rule.name": list(self.rule_names)}},
                    ]
                }
            },
            "sort": [{"@timestamp": "asc"}],
            "size": self.size,
        }

    def fetch_hits(self, es: Elasticsearch, time_window: str) -> list[dict[str, Any]]:
        """Execute search and return raw hits (each item is the full ES hit dict)."""
        response = es.search(index=ALERTS_SECURITY_INDEX, body=self.build_body(time_window))
        return response.get("hits", {}).get("hits", [])


class EqlQueryStub:
    """
    Placeholder for future EQL-based or custom-query alert polling.

    Mirrors the fetch_hits(es, time_window) interface but does not run until
    an EQL collector plugin is implemented.
    """

    def fetch_hits(self, es: Elasticsearch, time_window: str) -> list[dict[str, Any]]:
        raise NotImplementedError(
            "EQL / custom query alert polling is not implemented yet; "
            "use ThresholdTermsQuery with threshold detection rules."
        )
