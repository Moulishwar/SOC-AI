"""Paths for SOC-wide storage (allowlist, blocklist, audit)."""

from common import STORAGE_BASE

ALLOWLIST_PATH = STORAGE_BASE / "allowlist.json"
BLOCKLIST_PATH = STORAGE_BASE / "blocklist.json"
AUDIT_DIR = STORAGE_BASE / "audit"
AUDIT_LOG_PATH = AUDIT_DIR / "audit_log.jsonl"
