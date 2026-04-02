"""Collector registry."""

import pytest

from app.collectors.registry import all_collectors, enabled_collector_ids, get, register_defaults


def test_register_defaults_idempotent():
    register_defaults()
    a = all_collectors()
    register_defaults()
    b = all_collectors()
    assert len(a) == len(b) == 3
    assert {c.id for c in a} == {"ssh", "sql_inject", "log_tampering"}


def test_get_ssh_sql_inject_log_tampering():
    ssh = get("ssh")
    assert ssh.id == "ssh"
    sql = get("sql_inject")
    assert sql.id == "sql_inject"
    lt = get("log_tampering")
    assert lt.id == "log_tampering"


def test_get_unknown_raises():
    with pytest.raises(KeyError, match="Unknown collector"):
        get("nonexistent")


def test_enabled_collector_ids_cli_semantics():
    assert enabled_collector_ids(False, False, False) == [
        "ssh",
        "sql_inject",
        "log_tampering",
    ]
    assert enabled_collector_ids(True, False, False) == ["ssh"]
    assert enabled_collector_ids(False, True, False) == ["sql_inject"]
    assert enabled_collector_ids(False, False, True) == ["log_tampering"]
    assert enabled_collector_ids(True, True, False) == ["ssh", "sql_inject"]
