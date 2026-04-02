"""Apply blocked IPv4 list to nftables set ``inet soc_ai_blocklist blocked`` (requires root)."""

from __future__ import annotations

import ipaddress
import subprocess
from pathlib import Path


TABLE = "inet"
TABLE_NAME = "soc_ai_blocklist"
SET_NAME = "blocked"


def _run_nft(args: list[str], *, check: bool = True):
    return subprocess.run(
        ["nft", *args],
        check=check,
        capture_output=True,
        text=True,
    )


def table_exists() -> bool:
    r = subprocess.run(
        ["nft", "list", "table", TABLE, TABLE_NAME],
        capture_output=True,
        text=True,
    )
    return r.returncode == 0


def ensure_bootstrap(bootstrap_nft: Path | None = None) -> None:
    """
    Create table/set/chain if missing by loading ``bootstrap.nft`` next to this file.
    """
    if table_exists():
        return
    if bootstrap_nft is None:
        bootstrap_nft = Path(__file__).resolve().parent / "bootstrap.nft"
    if not bootstrap_nft.is_file():
        raise FileNotFoundError(f"Missing {bootstrap_nft}; cannot bootstrap nftables")
    _run_nft(["-f", str(bootstrap_nft)])


def validate_ipv4(ip: str) -> str:
    try:
        return str(ipaddress.IPv4Address(ip.strip()))
    except ValueError as e:
        raise ValueError(f"Invalid IPv4 address: {ip!r}") from e


def sync_blocked_ips(ips: list[str]) -> None:
    """Replace set contents with ``ips`` (validated IPv4)."""
    ensure_bootstrap()
    normalized = [validate_ipv4(x) for x in ips]
    # Flush then re-add (idempotent full sync)
    r_flush = subprocess.run(
        ["nft", "flush", "set", TABLE, TABLE_NAME, SET_NAME],
        capture_output=True,
        text=True,
    )
    if r_flush.returncode != 0:
        raise RuntimeError(f"nft flush set failed: {r_flush.stderr or r_flush.stdout}")

    for ip in normalized:
        # One brace token, e.g. "{ 203.0.113.1 }"
        elem = f"{{ {ip} }}"
        r = subprocess.run(
            ["nft", "add", "element", TABLE, TABLE_NAME, SET_NAME, elem],
            capture_output=True,
            text=True,
        )
        if r.returncode != 0:
            raise RuntimeError(f"nft add element failed for {ip}: {r.stderr or r.stdout}")
