"""Log tampering remote remediate (httpx POST to Ubuntu)."""

import pytest

from app.remediation.remote_remediate import (
    push_remediate_to_remote,
    service_from_attack_type,
)


def test_service_from_attack_type():
    assert service_from_attack_type("log_tampering:elastic-agent") == "elastic-agent"
    assert service_from_attack_type("log_tampering:unknown") is None
    assert service_from_attack_type("log_tampering:") is None
    assert service_from_attack_type(None) is None
    assert service_from_attack_type("brute_force") is None


def test_push_remediate_calls_httpx(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LOG_TAMPERING_REMEDIATE_ENABLED", "1")
    monkeypatch.setenv("LOG_TAMPERING_REMEDIATE_URL", "http://example.invalid/v1/remediate")
    monkeypatch.setenv("BLOCKLIST_SYNC_SECRET", "secret-token")

    calls: list[tuple] = []

    class FakeResp:
        status_code = 200
        text = "ok"

    class FakeClient:
        def __init__(self, *a, **k):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            pass

        def post(self, url, json=None, headers=None):
            calls.append((url, json, headers))
            return FakeResp()

    monkeypatch.setattr("app.remediation.remote_remediate.httpx.Client", FakeClient)

    push_remediate_to_remote("elastic-agent")

    assert len(calls) == 1
    assert calls[0][0] == "http://example.invalid/v1/remediate"
    assert calls[0][1] == {"service": "elastic-agent"}
    assert calls[0][2]["Authorization"] == "Bearer secret-token"


def test_push_remediate_skips_when_disabled(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("LOG_TAMPERING_REMEDIATE_ENABLED", raising=False)
    monkeypatch.setenv("LOG_TAMPERING_REMEDIATE_URL", "http://example.invalid/v1/remediate")
    monkeypatch.setenv("BLOCKLIST_SYNC_SECRET", "x")
    push_remediate_to_remote("elastic-agent")
