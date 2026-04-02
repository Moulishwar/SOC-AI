"""Register built-in collectors and resolve by id."""

from __future__ import annotations

from app.collectors.protocol import Collector
from app.collectors.threshold_collector import (
    build_log_tampering_collector,
    build_sql_inject_collector,
    build_ssh_collector,
)

_registry: dict[str, Collector] | None = None


def register_defaults() -> None:
    """Idempotent registration of ssh, sql_inject, and log_tampering threshold collectors."""
    global _registry
    _registry = {
        "ssh": build_ssh_collector(),
        "sql_inject": build_sql_inject_collector(),
        "log_tampering": build_log_tampering_collector(),
    }


def get(name: str) -> Collector:
    """Return collector by stable id (ssh, sql_inject, log_tampering)."""
    if _registry is None:
        register_defaults()
    assert _registry is not None
    try:
        return _registry[name]
    except KeyError as e:
        raise KeyError(f"Unknown collector: {name!r}") from e


def all_collectors() -> list[Collector]:
    """All registered collectors (order: ssh, sql_inject, log_tampering)."""
    if _registry is None:
        register_defaults()
    assert _registry is not None
    return [_registry[k] for k in ("ssh", "sql_inject", "log_tampering")]


def enabled_collector_ids(ssh: bool, sql_inject: bool, log_tampering: bool) -> list[str]:
    """CLI: if no collector flag, run all three; else only selected flags."""
    if not ssh and not sql_inject and not log_tampering:
        return ["ssh", "sql_inject", "log_tampering"]
    out: list[str] = []
    if ssh:
        out.append("ssh")
    if sql_inject:
        out.append("sql_inject")
    if log_tampering:
        out.append("log_tampering")
    return out
