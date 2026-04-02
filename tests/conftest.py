# Pytest runs with project root as cwd; imports app.* resolve from there.

import pytest


@pytest.fixture(autouse=True)
def _no_blocklist_remote_sync(monkeypatch: pytest.MonkeyPatch) -> None:
    """Avoid real HTTP calls when tests update blocklist.json."""
    monkeypatch.delenv("BLOCKLIST_SYNC_URL", raising=False)
    monkeypatch.delenv("BLOCKLIST_SYNC_SECRET", raising=False)
    monkeypatch.delenv("BLOCKLIST_SYNC_TOKEN", raising=False)
    monkeypatch.delenv("LOG_TAMPERING_REMEDIATE_URL", raising=False)
    monkeypatch.delenv("LOG_TAMPERING_REMEDIATE_ENABLED", raising=False)
