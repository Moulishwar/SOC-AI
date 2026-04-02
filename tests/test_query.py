"""Elasticsearch query strategies."""

import pytest
from unittest.mock import MagicMock

from app.collectors.query import ALERTS_SECURITY_INDEX, EqlQueryStub, ThresholdTermsQuery


def test_threshold_terms_query_build_body():
    q = ThresholdTermsQuery(("SSH Authentication", "SQL Injection"), size=100)
    body = q.build_body("now-5m")
    assert body["size"] == 100
    assert body["sort"] == [{"@timestamp": "asc"}]
    filters = body["query"]["bool"]["filter"]
    assert {"range": {"@timestamp": {"gte": "now-5m"}}} in filters
    assert {"terms": {"kibana.alert.rule.name": ["SSH Authentication", "SQL Injection"]}} in filters


def test_threshold_terms_query_fetch_hits_calls_search():
    q = ThresholdTermsQuery(("SQL Injection",))
    es = MagicMock()
    es.search.return_value = {"hits": {"hits": [{"_id": "1"}]}}
    hits = q.fetch_hits(es, "now-1h")
    assert hits == [{"_id": "1"}]
    es.search.assert_called_once()
    call_kw = es.search.call_args
    assert call_kw[1].get("index") == ALERTS_SECURITY_INDEX or call_kw[0][0] == ALERTS_SECURITY_INDEX


def test_eql_query_stub_raises():
    stub = EqlQueryStub()
    with pytest.raises(NotImplementedError, match="EQL"):
        stub.fetch_hits(MagicMock(), "now-5m")
