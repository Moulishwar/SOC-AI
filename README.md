# SOC-AI

Python tooling that sits beside **Elasticsearch**, **Kibana**, and **Elastic Fleet**: it polls **Kibana Security** detection alerts, normalizes them, stores them in **SQLite**, and can **export incidents** and run an **LLM triage** step. The goal is a small SOC-style loop from alert → structured record → optional AI-assisted decisioning.

## Lab topology (high level)

| Role | Where |
|------|--------|
| Elasticsearch, Kibana, Fleet server | Windows host |
| Victim workload (e.g. Ubuntu) | VM on the host |
| Attack tooling (e.g. Kali) | VM on the host |

Traffic and telemetry from the VMs are expected to flow into the Elastic stack on the host; this project does not document how to install or wire that stack.

## OWASP Top 10 (three categories in scope)

This lab touches **three categories from the OWASP Top 10** (2021-style numbering):

- **A07 – Authentication failures** — abused or guessed credentials, SSH authentication abuse.
- **A05 – Injection** — SQL injection against application data paths.
- **A09 – Logging and alerting failures** — weak or missing coverage for **log tampering** and related integrity issues.

SOC-AI ingests the **detections** your rules emit (not the attacks themselves).

## Collectors

All collectors follow the same idea: query `.alerts-security.alerts-*` for a time window, match **rule names** you configure in Kibana/Fleet, deduplicate into **incidents**, persist **alerts** in a per-domain SQLite database under `app/storage/`, and support listing/exporting incidents for analysis or LLM triage.

### SSH

Maps to **A07**-style scenarios. Matches detection rules such as **SSH Authentication** and **SSH Brute Force Detection**, correlates with **`logs-*`** (e.g. `system.auth`) where applicable, and classifies activity (e.g. brute force vs. suspicious auth). Storage: `app/storage/ssh/`.

### SQL injection

Maps to **A05**. Matches **SQL Injection** (and related) rule names, correlates with **`logs-*`** (e.g. `apache.access`) for context, and classifies SQL injection vs. suspicious SQL-related activity. Storage: `app/storage/sql_inject/`.

### Log tampering

Maps to **A09**. Targets alerts that indicate **log integrity** problems (deletion, truncation, or unauthorized changes to logging pipelines). Uses the same normalization and storage pattern as the other collectors so incidents stay comparable in tooling and exports. Storage: `app/storage/log_tampering/` (when that collector is enabled in your tree).

## AI triage

`app/ai/` implements a **DecisionEngine** that takes an exported incident plus enrichment (alert samples, counts) and returns structured fields such as classification, severity, recommended playbook, and actions. Configure the LLM via environment variables expected by `app/ai/client.py` (see `.env` locally; secrets are not committed).

## Configuration

- **Elasticsearch**: `ELASTICSEARCH_URL` or `ELASTICSEARCH_HOST` (and optional `ELASTICSEARCH_USER` / `ELASTICSEARCH_PASSWORD`) — see `common.py`.
- **Polling**: interval and time window are defined in `common.py` (`POLL_INTERVAL_SEC`, `TIME_WINDOW`).

## Run (from repository root)

```bash
pip install -r requirements.txt
python main.py              # default: enabled collectors (e.g. SSH + SQL injection)
python main.py --once       # single poll
python main.py --ssh --sql-inject --once   # both explicitly
```

Use **`--ssh`** or **`--sql-inject`** alone when a command requires exactly one backend (e.g. `--list-incidents`, `--export-incident`, `--del`). If your branch adds a log tampering entrypoint, it will follow the same CLI style (e.g. `--log-tampering`) for that stream only.

## Requirements

See `requirements.txt` (Elasticsearch Python client, HTTP stack for the LLM, etc.).
