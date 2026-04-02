"""Append-only JSONL audit log for SOC pipeline runs."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from app.storage import AUDIT_DIR, AUDIT_LOG_PATH


def append_audit_record(record: dict[str, Any], *, path: Path | None = None) -> None:
    """Append one JSON object as a single line to the audit log."""
    p = path if path is not None else AUDIT_LOG_PATH
    p.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(record, ensure_ascii=False, default=str) + "\n"
    with p.open("a", encoding="utf-8") as f:
        f.write(line)
