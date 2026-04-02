# Blocklist sync + remediate API (Ubuntu + nftables / systemd)

Minimal **FastAPI** service on Ubuntu that:

1. **`POST /v1/sync`** — push firewall blocklist (nftables), same as before.
2. **`POST /v1/remediate`** — start an allowlisted systemd unit (for log-tampering response from the Windows SOC).

Authentication for both: **`Authorization: Bearer <token>`** (same value as `BLOCKLIST_SYNC_SECRET` on the Windows host).

---

## Blocklist: `POST /v1/sync`

JSON body:

```json
{ "blocked_ips": ["203.0.113.1", "198.51.100.2"] }
```

The server replaces the contents of the nftables set **`inet soc_ai_blocklist blocked`** and drops traffic matching **`ip saddr @blocked`** on the **`input`** hook (see `bootstrap.nft`). **Requires root** (or `CAP_NET_ADMIN`) to run `nft`.

---

## Remediate: `POST /v1/remediate`

JSON body:

```json
{ "service": "elastic-agent" }
```

Allowed **`service`** values (must match the SOC log-tampering rule): **`elastic-agent`**, **`rsyslog`**, **`auditd`**, **`auditbeat`**.

The handler runs **`systemctl start <service>`** as the same user as the API process (**root** is required for reliable `systemctl` on typical installs). Returns **`400`** if the service name is not in the allowlist; **`500`** if `systemctl` fails.

Bind and network hardening are the same as for blocklist sync (localhost + SSH tunnel, or UFW source allowlist).

---

## 1. Install packages (Ubuntu)

```bash
sudo apt update
sudo apt install -y nftables python3-venv
sudo systemctl enable nftables
```

---

## 2. Deploy files

Copy this directory to the server, e.g. `/opt/soc-ai-blocklist/`:

- `app.py`
- `nft_apply.py`
- `bootstrap.nft`

Create a venv and install deps:

```bash
cd /opt/soc-ai-blocklist
sudo python3 -m venv venv
sudo ./venv/bin/pip install -r requirements-ubuntu.txt
```

---

## 3. Bootstrap nftables (once)

If the table does not exist yet:

```bash
sudo nft -f /opt/soc-ai-blocklist/bootstrap.nft
```

Verify:

```bash
sudo nft list table inet soc_ai_blocklist
```

---

## 4. Environment

Create `/etc/default/blocklist-sync` (used by systemd):

```bash
BLOCKLIST_SYNC_SECRET=your-long-random-token
BLOCKLIST_SYNC_BIND=127.0.0.1
BLOCKLIST_SYNC_PORT=8443
```

- **`BLOCKLIST_SYNC_SECRET`**: must match **`BLOCKLIST_SYNC_SECRET`** (or `BLOCKLIST_SYNC_TOKEN`) on Windows.
- Bind **`127.0.0.1`** and use an **SSH tunnel** from Windows, or bind **`0.0.0.0`** and restrict with **UFW** to the SOC host IP only.

```bash
sudo chmod 600 /etc/default/blocklist-sync
```

---

## 5. systemd

Adjust paths in `systemd/blocklist-sync.service` if needed, then:

```bash
sudo cp systemd/blocklist-sync.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now blocklist-sync
```

The same service runs both **`/v1/sync`** and **`/v1/remediate`**; ensure it runs as **root** so **`nft`** and **`systemctl start`** succeed.

---

## 6. Test

Blocklist:

```bash
curl -sS -X POST "http://127.0.0.1:8443/v1/sync" \
  -H "Authorization: Bearer your-long-random-token" \
  -H "Content-Type: application/json" \
  -d '{"blocked_ips":["203.0.113.5"]}'
```

Remediate (example):

```bash
curl -sS -X POST "http://127.0.0.1:8443/v1/remediate" \
  -H "Authorization: Bearer your-long-random-token" \
  -H "Content-Type: application/json" \
  -d '{"service":"elastic-agent"}'
```

Health:

```bash
curl -sS http://127.0.0.1:8443/health
```

---

## Windows SOC host

### Blocklist

In `.env` (same repo as `main.py`):

```env
BLOCKLIST_SYNC_URL=http://UBUNTU_IP:8443/v1/sync
BLOCKLIST_SYNC_SECRET=your-long-random-token
```

When `add_ip_to_blocklist` / `remove_ip_from_blocklist` updates `app/storage/blocklist.json`, the full list is pushed to Ubuntu.

### Log tampering auto-remediate (optional)

When **`main.py`** ingests a **new** “Log tampering” alert and the normalized `attack_type` is like `log_tampering:elastic-agent`, the collector can **POST** to Ubuntu to run **`systemctl start`** for that unit.

In `.env`:

```env
LOG_TAMPERING_REMEDIATE_ENABLED=1
LOG_TAMPERING_REMEDIATE_URL=http://UBUNTU_IP:8443/v1/remediate
BLOCKLIST_SYNC_SECRET=your-long-random-token
```

- **`LOG_TAMPERING_REMEDIATE_ENABLED`**: set to **`1`**, **`true`**, **`yes`**, or **`on`** to enable; if unset or false, no remediate HTTP calls are made.
- **`LOG_TAMPERING_REMEDIATE_URL`**: full URL including **`/v1/remediate`**.
- Reuse the same **`BLOCKLIST_SYNC_SECRET`** (or **`BLOCKLIST_SYNC_TOKEN`**) as the Bearer token for the Ubuntu API.

If the service was **masked** or **disabled**, `systemctl start` alone may fail; operators may need **`systemctl unmask`** / **`enable`** out of band.

---

## Security

- Prefer **localhost + SSH tunnel** or **UFW** source IP allowlist.
- For production, terminate **TLS** with nginx/Caddy in front and keep Bearer token strong.
- **`/v1/remediate`** can start sensitive services; keep the allowlist tight and the token secret.
- mTLS can be added later at the reverse proxy.

---

## Troubleshooting

- **`nft` permission denied**: run the service as **root** (or grant `CAP_NET_ADMIN`).
- **`systemctl` permission denied / failed**: run the API as **root**, or grant appropriate polkit/D-Bus rights (root is simplest).
- **Rule not blocking**: confirm traffic hits the **INPUT** hook on the correct interface; test with `nft list ruleset`.
- **400 Bad Request** on `/v1/sync`: invalid IPv4 in `blocked_ips`; only IPv4 is supported in this bootstrap.
- **400** on `/v1/remediate`: service not in the allowlist.
- **500** on `/v1/remediate**: see response body for `systemctl` stderr.
