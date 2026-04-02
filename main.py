"""
SOC-AI alert collector - single entry point.
Run: python main.py

Supports SSH, SQL Injection, and Log tampering collectors (via app.collectors.registry).
"""
import argparse
import json
import time
from pathlib import Path

from datetime import datetime, timezone

from common import get_es_client, POLL_INTERVAL_SEC, TIME_WINDOW
from app.collectors.registry import enabled_collector_ids, get
from app.ai.decision_engine import DecisionEngine
from app.ai.evidence import build_evidence
from app.enrichment.gather import gather_enrichment
from app.policy.policy_engine import FinalAction, apply_policy
from app.remediation.blocklist import add_ip_to_blocklist
from app.reporting.audit import append_audit_record

_COLLECTOR_LABELS = {
    "ssh": "SSH",
    "sql_inject": "SQL Injection",
    "log_tampering": "Log tampering",
}


def _build_cli() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="main.py", add_help=True)
    p.add_argument("--ssh", action="store_true", help="Run SSH collector only")
    p.add_argument("--sql-inject", action="store_true", help="Run SQL Injection collector only")
    p.add_argument(
        "--log-tampering",
        action="store_true",
        dest="log_tampering",
        help="Run Log tampering collector only",
    )
    p.add_argument("--once", action="store_true", help="Run one poll and exit")
    p.add_argument(
        "--list-incidents",
        nargs="?",
        const="20",
        help='List latest N incidents (default 20) or "all". Requires exactly one of --ssh, --sql-inject, --log-tampering.',
    )
    p.add_argument(
        "--list-alerts",
        type=int,
        nargs="?",
        const=20,
        help="List latest N alerts (default 20). Requires exactly one of --ssh, --sql-inject, --log-tampering.",
    )
    p.add_argument(
        "--export-incident",
        help='Export one incident id, or "all". Requires exactly one of --ssh, --sql-inject, --log-tampering.',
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
        help="Delete alerts older than N days. Requires exactly one of --ssh, --sql-inject, --log-tampering.",
    )
    return p


def _run_soc_pipeline_on_export(export_path: Path, collector_id: str) -> tuple[Path, Path]:
    """
    Enrichment -> LLM -> policy -> blocklist (if BLOCK) -> audit.
    Writes ``*_ai_decision.json`` and ``*_ai_soc_report.json`` beside the export
    (same folder as ``exports/incident_<id>/incident_<id>.json``).
    """
    bundle = json.loads(export_path.read_text(encoding="utf-8"))
    incident = bundle.get("incident", {}) or {}
    alerts = bundle.get("alerts", []) or []
    ip = incident.get("source_ip") or ""

    base_enrichment = gather_enrichment(ip, incident_bundle=bundle)
    incident_llm, enrichment_llm = build_evidence(incident, alerts, base_enrichment)

    engine = DecisionEngine()
    decision = engine.analyze_with_fallback(incident=incident_llm, enrichment=enrichment_llm)

    policy_evidence = {
        "source_ip": ip,
        "allowlisted": bool(base_enrichment.get("allowlisted")),
        "previously_blocked": bool(base_enrichment.get("previously_blocked")),
    }
    outcome = apply_policy(policy_evidence, decision)

    blocklist_updated = False
    # source_ip is the victim host for log tampering; never blocklist it.
    if (
        collector_id != "log_tampering"
        and outcome.final_action == FinalAction.BLOCK
        and ip
    ):
        blocklist_updated = add_ip_to_blocklist(ip)

    incident_id = incident.get("id")
    audit_record = {
        "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "collector_id": collector_id,
        "incident_id": incident_id,
        "source_ip": ip,
        "export_path": str(export_path),
        "llm_decision": {
            "classification": decision.get("classification"),
            "recommended_actions": decision.get("recommended_actions"),
            "recommended_playbook": decision.get("recommended_playbook"),
            "risk_score": decision.get("risk_score"),
            "confidence": decision.get("confidence"),
        },
        "policy": {
            "final_action": outcome.final_action.value,
            "reason_code": outcome.reason_code,
            "human_reason": outcome.human_reason,
        },
        "blocklist_updated": blocklist_updated,
    }
    append_audit_record(audit_record)

    ai_path = export_path.with_name(f"{export_path.stem}_ai_decision.json")
    ai_path.write_text(json.dumps(decision, indent=2), encoding="utf-8")

    soc_payload = {
        "export_path": str(export_path),
        "collector_id": collector_id,
        "incident_id": incident_id,
        "source_ip": ip,
        "llm_decision": decision,
        "policy": {
            "final_action": outcome.final_action.value,
            "reason_code": outcome.reason_code,
            "human_reason": outcome.human_reason,
        },
        "blocklist_updated": blocklist_updated,
    }
    soc_path = export_path.with_name(f"{export_path.stem}_ai_soc_report.json")
    soc_path.write_text(json.dumps(soc_payload, indent=2), encoding="utf-8")
    return ai_path, soc_path


def _get_collectors(args) -> tuple[bool, bool, bool]:
    """Return (ssh_enabled, sql_inject_enabled, log_tampering_enabled). Default all if none specified."""
    ssh_on = args.ssh
    sql_on = args.sql_inject
    lt_on = args.log_tampering
    if not ssh_on and not sql_on and not lt_on:
        return (True, True, True)
    return (ssh_on, sql_on, lt_on)


def _get_collector_for_query(args) -> str | None:
    """Return exactly one collector id, or None if zero or multiple flags are set."""
    selected: list[str] = []
    if args.ssh:
        selected.append("ssh")
    if args.sql_inject:
        selected.append("sql_inject")
    if args.log_tampering:
        selected.append("log_tampering")
    if len(selected) != 1:
        return None
    return selected[0]


def main():
    args = _build_cli().parse_args()
    ssh_on, sql_on, lt_on = _get_collectors(args)
    collector = _get_collector_for_query(args)
    run_ids = enabled_collector_ids(ssh_on, sql_on, lt_on)

    # --- Delete ---
    if args.delete_days is not None:
        if collector is None:
            raise SystemExit(
                "--del requires exactly one of --ssh, --sql-inject, or --log-tampering."
            )
        get(collector).delete_older_than(args.delete_days)
        print(f"Deleted alerts older than {args.delete_days} days.")
        return

    # --- List incidents ---
    if args.list_incidents is not None:
        if collector is None:
            raise SystemExit(
                "--list-incidents requires exactly one of --ssh, --sql-inject, or --log-tampering."
            )
        val = str(args.list_incidents).strip().lower()
        limit = 0 if val == "all" else int(val)
        data = get(collector).list_incidents(limit=limit)
        print(json.dumps(data, indent=2))
        return

    # --- List alerts ---
    if args.list_alerts is not None:
        if collector is None:
            raise SystemExit(
                "--list-alerts requires exactly one of --ssh, --sql-inject, or --log-tampering."
            )
        data = get(collector).list_recent_alerts(limit=args.list_alerts)
        print(json.dumps(data, indent=2))
        return

    # --- Export incident ---
    if args.export_incident is not None:
        if collector is None:
            raise SystemExit(
                "--export-incident requires exactly one of --ssh, --sql-inject, or --log-tampering."
            )
        val = str(args.export_incident).strip().lower()
        mod = get(collector)
        if val == "all":
            incidents = mod.list_incidents(limit=0)
            for inc in incidents:
                out = mod.export_incident(int(inc["id"]), include_raw=args.include_raw)
                print(f"Exported incident {inc['id']} to: {out}")
                if args.ai_decision:
                    ai_out, soc_out = _run_soc_pipeline_on_export(out, collector)
                    print(f"AI decision for incident {inc['id']} saved to: {ai_out}")
                    print(f"SOC report for incident {inc['id']} saved to: {soc_out}")
        else:
            incident_id = int(val)
            out = mod.export_incident(incident_id, include_raw=args.include_raw)
            print(f"Exported incident {incident_id} to: {out}")
            if args.ai_decision:
                ai_out, soc_out = _run_soc_pipeline_on_export(out, collector)
                print(f"AI decision for incident {incident_id} saved to: {ai_out}")
                print(f"SOC report for incident {incident_id} saved to: {soc_out}")
        return

    # --- Poll (once or loop) ---
    es = get_es_client()
    labels = [_COLLECTOR_LABELS[cid] for cid in run_ids]

    if args.once:
        for cid in run_ids:
            c = get(cid)
            n = c.run_once(es)
            if n > 0:
                print(f"Stored {n} new {_COLLECTOR_LABELS[cid]} alert(s).")
        return

    print(f"Polling every {POLL_INTERVAL_SEC}s, time window: {TIME_WINDOW}")
    print(f"Collectors: {', '.join(labels)}")
    print("Ctrl+C to stop.\n")

    while True:
        try:
            for cid in run_ids:
                c = get(cid)
                n = c.run_once(es)
                if n > 0:
                    ts = time.strftime("%Y-%m-%d %H:%M:%S")
                    print(f"[{ts}] {_COLLECTOR_LABELS[cid]}: Stored {n} new alert(s).")
        except Exception as e:
            print(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] Error: {e}")
        time.sleep(POLL_INTERVAL_SEC)


if __name__ == "__main__":
    main()
