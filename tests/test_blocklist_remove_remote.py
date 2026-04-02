"""remove_ip_from_blocklist and optional remote sync."""

import json
from unittest.mock import MagicMock

import pytest

from app.remediation.blocklist import add_ip_to_blocklist, read_blocklist, remove_ip_from_blocklist
from app.remediation.remote_sync import push_blocklist_to_remote


def test_remove_ip_from_blocklist(tmp_path):
    p = tmp_path / "blocklist.json"
    add_ip_to_blocklist("203.0.113.1", path=p)
    assert remove_ip_from_blocklist("203.0.113.1", path=p) is True
    assert remove_ip_from_blocklist("203.0.113.1", path=p) is False
    data = read_blocklist(path=p)
    assert "203.0.113.1" not in data.get("blocked_ips", [])


def test_push_blocklist_to_remote_calls_httpx(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    p = tmp_path / "blocklist.json"
    p.write_text(json.dumps({"blocked_ips": ["198.51.100.2"], "updated_at": "x"}), encoding="utf-8")
    monkeypatch.setenv("BLOCKLIST_SYNC_URL", "http://example.invalid/v1/sync")
    monkeypatch.setenv("BLOCKLIST_SYNC_SECRET", "secret-token")

    mock_post = MagicMock()
    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_post.return_value = mock_response

    class FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def post(self, url, json=None, headers=None):
            mock_post(url, json=json, headers=headers)
            return mock_response

    monkeypatch.setattr("app.remediation.remote_sync.httpx.Client", FakeClient)

    push_blocklist_to_remote(p)

    mock_post.assert_called_once()
    call_kw = mock_post.call_args
    assert call_kw[0][0] == "http://example.invalid/v1/sync"
    assert call_kw[1]["json"] == {"blocked_ips": ["198.51.100.2"]}
    assert call_kw[1]["headers"]["Authorization"] == "Bearer secret-token"


def test_push_skips_without_url(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("BLOCKLIST_SYNC_URL", raising=False)
    # should not raise
    push_blocklist_to_remote()
