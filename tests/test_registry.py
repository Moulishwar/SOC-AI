"""Collector registry."""

import pytest

from app.collectors.registry import all_collectors, enabled_collector_ids, get, register_defaults


def test_register_defaults_idempotent():
    register_defaults()
    a = all_collectors()
    register_defaults()
    b = all_collectors()
    assert len(a) == len(b) == 2
    assert {c.id for c in a} == {"ssh", "sql_inject"}


def test_get_ssh_and_sql_inject():
    ssh = get("ssh")
    assert ssh.id == "ssh"
    sql = get("sql_inject")
    assert sql.id == "sql_inject"


def test_get_unknown_raises():
    with pytest.raises(KeyError, match="Unknown collector"):
        get("nonexistent")


def test_enabled_collector_ids_cli_semantics():
    assert enabled_collector_ids(False, False) == ["ssh", "sql_inject"]
    assert enabled_collector_ids(True, False) == ["ssh"]
    assert enabled_collector_ids(False, True) == ["sql_inject"]
    assert enabled_collector_ids(True, True) == ["ssh", "sql_inject"]
