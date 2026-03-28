"""SSH authentication / brute-force threshold collector."""

from app.collectors.threshold_collector import (
    SSH_AUTH_RULE_NAMES,
    build_ssh_collector,
    normalize_ssh_auth_alert,
)

__all__ = ["SSH_AUTH_RULE_NAMES", "build_ssh_collector", "normalize_ssh_auth_alert"]
