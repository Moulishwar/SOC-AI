"""
SOC-AI alert collector - single entry point.
Run: python main.py

Supports SSH and SQL Injection collectors.
"""
import argparse
import json
import time
from pathlib import Path

from common import get_es_client, POLL_INTERVAL_SEC, TIME_WINDOW
import ssh
import sql_inject
from app.ai.decision_engine import DecisionEngine


def _build_cli() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="main.py", add_help=True)
    p.add_argument("--ssh", action="store_true", help="Run SSH collector only")
    p.add_argument("--sql-inject", action="store_true", help="Run SQL Injection collector only")
    p.add_argument("--once", action="store_true", help="Run one poll and exit")
    p.add_argument(
        "--list-incidents",
        nargs="?",
        const="20",
        help='List latest N incidents (default 20) or "all". Requires --ssh or --sql-inject.',
    )
    p.add_argument(
        "--list-alerts",
        type=int,
        nargs="?",
        const=20,
        help="List latest N alerts (default 20). Requires --ssh or --sql-inject.",
    )
    p.add_argument(
        "--export-incident",
        help='Export one incident id, or "all". Requires --ssh or --sql-inject.',
    )
    p.add_argument("--include-raw", action="store_true", help="Include raw JSON in incident export")
    p.add_argument(
        "--ai-decision",
        action="store_true",
        help="When exporting incidents, also run LLM triage and save decision JSON next to export.",
    )
    p.add_argument(
        "--del",
        dest="delete_days",
        type=int,
        help="Delete alerts older than N days. Requires --ssh or --sql-inject.",
    )
    return p


def _run_ai_decision_on_export(export_path: Path) -> Path:
    """Load exported incident JSON and write LLM decision beside it."""
    bundle = json.loads(export_path.read_text(encoding="utf-8"))
    incident = bundle.get("incident", {})
    enrichment = {
        "alert_count": bundle.get("alert_count"),
        "alerts": bundle.get("alerts", []),
        "sample_events": bundle.get("sample_events", []),
    }
    decision = DecisionEngine().analyze(incident=incident, enrichment=enrichment)
    out_path = export_path.with_name(f"{export_path.stem}_ai_decision.json")
    out_path.write_text(json.dumps(decision, indent=2), encoding="utf-8")
    return out_path


def _get_collectors(args) -> tuple:
    """Return (ssh_enabled, sql_inject_enabled). Default both if neither specified."""
    ssh_on = args.ssh
    sql_on = args.sql_inject
    if not ssh_on and not sql_on:
        return (True, True)
    return (ssh_on, sql_on)


def _get_collector_for_query(args) -> str | None:
    """Return 'ssh', 'sql_inject', or None if invalid."""
    if args.ssh and not args.sql_inject:
        return "ssh"
    if args.sql_inject and not args.ssh:
        return "sql_inject"
    if args.ssh and args.sql_inject:
        return None  # ambiguous
    return None


def main():
    args = _build_cli().parse_args()
    ssh_on, sql_on = _get_collectors(args)
    collector = _get_collector_for_query(args)

    # --- Delete ---
    if args.delete_days is not None:
        if collector is None:
            raise SystemExit("--del requires exactly one of --ssh or --sql-inject.")
        if collector == "ssh":
            ssh.delete_older_than(args.delete_days)
        else:
            sql_inject.delete_older_than(args.delete_days)
        print(f"Deleted alerts older than {args.delete_days} days.")
        return

    # --- List incidents ---
    if args.list_incidents is not None:
        if collector is None:
            raise SystemExit("--list-incidents requires exactly one of --ssh or --sql-inject.")
        val = str(args.list_incidents).strip().lower()
        limit = 0 if val == "all" else int(val)
        if collector == "ssh":
            data = ssh.list_incidents(limit=limit)
        else:
            data = sql_inject.list_incidents(limit=limit)
        print(json.dumps(data, indent=2))
        return

    # --- List alerts ---
    if args.list_alerts is not None:
        if collector is None:
            raise SystemExit("--list-alerts requires exactly one of --ssh or --sql-inject.")
        if collector == "ssh":
            data = ssh.list_recent_alerts(limit=args.list_alerts)
        else:
            data = sql_inject.list_recent_alerts(limit=args.list_alerts)
        print(json.dumps(data, indent=2))
        return

    # --- Export incident ---
    if args.export_incident is not None:
        if collector is None:
            raise SystemExit("--export-incident requires exactly one of --ssh or --sql-inject.")
        val = str(args.export_incident).strip().lower()
        if collector == "ssh":
            mod = ssh
        else:
            mod = sql_inject
        if val == "all":
            incidents = mod.list_incidents(limit=0)
            for inc in incidents:
                out = mod.export_incident(int(inc["id"]), include_raw=args.include_raw)
                print(f"Exported incident {inc['id']} to: {out}")
                if args.ai_decision:
                    decision_out = _run_ai_decision_on_export(out)
                    print(f"AI decision for incident {inc['id']} saved to: {decision_out}")
        else:
            incident_id = int(val)
            out = mod.export_incident(incident_id, include_raw=args.include_raw)
            print(f"Exported incident {incident_id} to: {out}")
            if args.ai_decision:
                decision_out = _run_ai_decision_on_export(out)
                print(f"AI decision for incident {incident_id} saved to: {decision_out}")
        return

    # --- Poll (once or loop) ---
    es = get_es_client()
    labels = []
    if ssh_on:
        labels.append("SSH")
    if sql_on:
        labels.append("SQL Injection")

    if args.once:
        if ssh_on:
            n = ssh.run_once(es)
            if n > 0:
                print(f"Stored {n} new SSH auth alert(s).")
        if sql_on:
            n = sql_inject.run_once(es)
            if n > 0:
                print(f"Stored {n} new SQL Injection alert(s).")
        return

    print(f"Polling every {POLL_INTERVAL_SEC}s, time window: {TIME_WINDOW}")
    print(f"Collectors: {', '.join(labels)}")
    print("Ctrl+C to stop.\n")

    while True:
        try:
            if ssh_on:
                n = ssh.run_once(es)
                if n > 0:
                    print(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] SSH: Stored {n} new alert(s).")
            if sql_on:
                n = sql_inject.run_once(es)
                if n > 0:
                    print(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] SQL Injection: Stored {n} new alert(s).")
        except Exception as e:
            print(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] Error: {e}")
        time.sleep(POLL_INTERVAL_SEC)


if __name__ == "__main__":
    main()
