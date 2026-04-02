# Elastic Agent resilience (Ubuntu)

If an attacker with shell access runs `systemctl stop elastic-agent` (or `disable`, `mask`, `kill`) to blind monitoring, **deterministic** recovery is safer than LLM-driven automation.

## systemd `Restart=`

- **`Restart=on-failure`** or **`Restart=always`** helps when the process **crashes** or exits with an error code.
- A normal **`systemctl stop`** is often treated as a **clean** stop; **Restart=** may **not** bring the service back immediately after an intentional stop (behavior depends on unit and systemd version).
- **`systemctl mask`** prevents start until **unmask**; restart policies do not override a mask.

## Practical options

1. **Unit drop-in** (example idea): set `Restart=on-failure` and `RestartSec=` on the Elastic Agent unit so crashes recover quickly. Validate with `systemctl cat elastic-agent` (exact unit name may vary).
2. **systemd timer** or **cron**: periodic `systemctl is-active elastic-agent` and `systemctl start` if inactive — reduces blind time after a stop; tune interval vs. operational noise.
3. **Monitor from another host**: health check to Elasticsearch or Fleet; alert and **remote** runbook — attacker must disable multiple systems to hide activity.

## What not to do

- **Do not** wire an LLM to execute `systemctl` from alerts: nondeterministic, slow, and easy to abuse (prompt/injection via log fields).
- **Root** on the box can still edit units, mask services, firewall, or uninstall the agent. Resilience raises the bar; it does not replace **least privilege**, **immutable** baselines, and **off-box** evidence.

## Related detection

Custom SIEM rules (e.g. process execution of `systemctl stop|disable|mask` targeting `elastic-agent`, `rsyslog`, `auditd`) complement technical recovery.
