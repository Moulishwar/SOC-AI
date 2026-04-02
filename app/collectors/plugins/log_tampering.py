"""Log tampering (custom query rule) collector."""

from app.collectors.threshold_collector import (
    LOG_TAMPERING_RULE_NAMES,
    build_log_tampering_collector,
    normalize_log_tampering_alert,
)

__all__ = ["LOG_TAMPERING_RULE_NAMES", "build_log_tampering_collector", "normalize_log_tampering_alert"]
