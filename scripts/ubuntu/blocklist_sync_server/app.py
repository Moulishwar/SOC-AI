"""
Ubuntu blocklist sync API: POST /v1/sync (nftables) and POST /v1/remediate (systemctl start).
Requires root for nft and for systemctl; bind behind firewall or localhost.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException
from pydantic import BaseModel, Field
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

# Allow import when run from repo or from this directory
_sys_path = Path(__file__).resolve().parent
if str(_sys_path) not in sys.path:
    sys.path.insert(0, str(_sys_path))

from nft_apply import sync_blocked_ips, validate_ipv4

app = FastAPI(title="SOC-AI blocklist sync", version="1.0.0")
security = HTTPBearer(auto_error=True)


class SyncBody(BaseModel):
    blocked_ips: list[str] = Field(default_factory=list)


# Same allowlist as SOC-AI log tampering rule (elastic-agent, rsyslog, auditd, auditbeat).
ALLOWED_REMEDIATE_SERVICES = frozenset(
    {"elastic-agent", "rsyslog", "auditd", "auditbeat"}
)


class RemediateBody(BaseModel):
    service: str = Field(..., min_length=1)


def _expected_token() -> str:
    t = os.environ.get("BLOCKLIST_SYNC_SECRET") or os.environ.get("BLOCKLIST_SYNC_TOKEN")
    if not t:
        raise RuntimeError("Set BLOCKLIST_SYNC_SECRET in the environment for the API server")
    return t.strip()


def _verify_token(credentials: HTTPAuthorizationCredentials) -> None:
    if credentials.credentials != _expected_token():
        raise HTTPException(status_code=401, detail="Invalid or missing token")


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/v1/sync")
def sync_endpoint(
    body: SyncBody,
    credentials: HTTPAuthorizationCredentials = Depends(security),
) -> dict[str, object]:
    _verify_token(credentials)
    # Validate all IPs before touching nft
    clean: list[str] = []
    for ip in body.blocked_ips:
        try:
            clean.append(validate_ipv4(ip))
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e)) from e
    try:
        sync_blocked_ips(clean)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e)) from e
    return {"ok": True, "applied": len(clean)}


@app.post("/v1/remediate")
def remediate_endpoint(
    body: RemediateBody,
    credentials: HTTPAuthorizationCredentials = Depends(security),
) -> dict[str, object]:
    """
    Start an allowlisted systemd unit (e.g. after log-tampering detection on Windows).
    """
    _verify_token(credentials)
    svc = body.service.strip()
    if svc not in ALLOWED_REMEDIATE_SERVICES:
        raise HTTPException(
            status_code=400,
            detail=f"service not allowed; must be one of: {sorted(ALLOWED_REMEDIATE_SERVICES)}",
        )
    try:
        r = subprocess.run(
            ["systemctl", "start", svc],
            check=True,
            capture_output=True,
            text=True,
            timeout=120,
        )
    except subprocess.TimeoutExpired as e:
        raise HTTPException(status_code=504, detail="systemctl start timed out") from e
    except subprocess.CalledProcessError as e:
        err = (e.stderr or e.stdout or str(e))[:2000]
        raise HTTPException(status_code=500, detail=err) from e
    return {"ok": True, "service": svc, "stdout": (r.stdout or "").strip()[:500]}


def main() -> None:
    import uvicorn

    host = os.environ.get("BLOCKLIST_SYNC_BIND", "0.0.0.0")
    port = int(os.environ.get("BLOCKLIST_SYNC_PORT", "8443"))
    uvicorn.run(app, host=host, port=port)


if __name__ == "__main__":
    main()
