"""Register built-in collectors and resolve by id."""

from __future__ import annotations

from app.collectors.protocol import Collector
from app.collectors.threshold_collector import build_ssh_collector, build_sql_inject_collector

_registry: dict[str, Collector] | None = None


def register_defaults() -> None:
    """Idempotent registration of ssh and sql_inject threshold collectors."""
    global _registry
    _registry = {
        "ssh": build_ssh_collector(),
        "sql_inject": build_sql_inject_collector(),
    }


def get(name: str) -> Collector:
    """Return collector by stable id (ssh, sql_inject)."""
    if _registry is None:
        register_defaults()
    assert _registry is not None
    try:
        return _registry[name]
    except KeyError as e:
        raise KeyError(f"Unknown collector: {name!r}") from e


def all_collectors() -> list[Collector]:
    """All registered collectors (order: ssh, sql_inject)."""
    if _registry is None:
        register_defaults()
    assert _registry is not None
    return [_registry[k] for k in ("ssh", "sql_inject")]


def enabled_collector_ids(ssh: bool, sql_inject: bool) -> list[str]:
    """CLI: if neither flag, run both; else only selected flags."""
    if not ssh and not sql_inject:
        return ["ssh", "sql_inject"]
    out: list[str] = []
    if ssh:
        out.append("ssh")
    if sql_inject:
        out.append("sql_inject")
    return out
