"""Command-line interface for OpsTriage diagnostics and log analysis."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from src.database import DEFAULT_DB_PATH, create_ticket_with_triage, init_db
from src.diagnostics import collect_endpoint_diagnostics
from src.triage_engine import analyze_log


def main() -> int:
    """Parse CLI subcommands and execute OpsTriage workflows."""
    parser = argparse.ArgumentParser(description="OpsTriage — Log Triage & Endpoint Diagnostics CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    triage_cmd = sub.add_parser("triage", help="Analyze a log file, mask PII, and print RCA Markdown")
    triage_cmd.add_argument("logfile", type=Path, help="Path to raw log file")
    triage_cmd.add_argument("--save", action="store_true", help="Save ticket and RCA to opstriage.db")
    triage_cmd.add_argument("--asset-id", default=None, help="Optional asset ID to link")

    sub.add_parser("diagnostics", help="Run local endpoint and DNS diagnostics")

    args = parser.parse_args()

    if args.command == "diagnostics":
        print(json.dumps(collect_endpoint_diagnostics(), indent=2))
        return 0

    raw_text = args.logfile.read_text(encoding="utf-8")
    result = analyze_log(raw_text, source_name=args.logfile.name)
    if args.save:
        init_db(DEFAULT_DB_PATH, seed=True)
        ticket_id = create_ticket_with_triage(
            DEFAULT_DB_PATH,
            asset_id=args.asset_id,
            source_name=args.logfile.name,
            title=result.title,
            category=result.category,
            severity=result.severity,
            summary=result.summary,
            remediation=result.remediation,
            redacted_log=result.redacted_log,
            pii_items_masked=result.pii_items_masked,
            engine_mode=result.engine_mode,
            confidence=result.confidence,
            rca_markdown=result.rca_markdown,
        )
        print(f"[Saved Ticket #{ticket_id}]\n")

    print(result.rca_markdown)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
