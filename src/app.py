"""Flask web application and REST API for OpsTriage."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from flask import Flask, Response, jsonify, render_template, request

from src.database import (
    DEFAULT_DB_PATH,
    create_ticket_with_triage,
    export_tickets_csv,
    get_dashboard_metrics,
    init_db,
    list_assets,
    list_tickets,
    update_ticket_status,
    upsert_local_asset,
)
from src.diagnostics import collect_endpoint_diagnostics
from src.triage_engine import analyze_log

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def create_app(db_path: Path | str | None = None) -> Flask:
    """Create and configure the OpsTriage Flask application."""
    app = Flask(
        __name__,
        template_folder=str(PROJECT_ROOT / "templates"),
    )
    resolved_db = Path(db_path) if db_path else DEFAULT_DB_PATH
    app.config["DB_PATH"] = resolved_db
    init_db(resolved_db, seed=True)

    @app.get("/")
    def index() -> str:
        """Render the main IT Operations & Log Triage console."""
        db = app.config["DB_PATH"]
        return render_template(
            "index.html",
            metrics=get_dashboard_metrics(db),
            tickets=list_tickets(db),
            assets=list_assets(db),
        )

    @app.get("/api/health")
    def health() -> Response:
        """Return service readiness metadata."""
        return jsonify({"status": "ok", "service": "opstriage"})

    @app.get("/api/metrics")
    def metrics() -> Response:
        """Return current KPI summary metrics."""
        return jsonify(get_dashboard_metrics(app.config["DB_PATH"]))

    @app.get("/api/tickets")
    def get_tickets() -> Response:
        """Return filtered incident tickets."""
        severity = request.args.get("severity") or None
        status = request.args.get("status") or None
        return jsonify({"tickets": list_tickets(app.config["DB_PATH"], severity=severity, status=status)})

    @app.post("/api/triage")
    def run_triage() -> tuple[Response, int] | Response:
        """Mask PII, classify a submitted error log, and persist a ticket + RCA."""
        payload: dict[str, Any] = request.get_json(silent=True) or {}
        raw_log = str(payload.get("raw_log", ""))
        source_name = str(payload.get("source_name") or "manual-paste").strip()
        asset_id = str(payload.get("asset_id") or "").strip() or None

        try:
            result = analyze_log(raw_log, source_name=source_name)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

        db = app.config["DB_PATH"]
        ticket_id = create_ticket_with_triage(
            db,
            asset_id=asset_id,
            source_name=source_name,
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

        return jsonify(
            {
                "ticket_id": ticket_id,
                "title": result.title,
                "category": result.category,
                "severity": result.severity,
                "summary": result.summary,
                "remediation": result.remediation,
                "redacted_log": result.redacted_log,
                "pii_items_masked": result.pii_items_masked,
                "pii_categories": result.pii_categories,
                "engine_mode": result.engine_mode,
                "confidence": result.confidence,
                "rca_markdown": result.rca_markdown,
                "metrics": get_dashboard_metrics(db),
            }
        ), 201

    @app.patch("/api/tickets/<int:ticket_id>")
    def patch_ticket(ticket_id: int) -> tuple[Response, int] | Response:
        """Update ticket lifecycle status."""
        payload: dict[str, Any] = request.get_json(silent=True) or {}
        new_status = str(payload.get("status", "")).strip()
        try:
            updated = update_ticket_status(app.config["DB_PATH"], ticket_id, new_status)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

        if not updated:
            return jsonify({"error": "Ticket not found."}), 404
        return jsonify({"ticket_id": ticket_id, "status": new_status})

    @app.post("/api/diagnostics")
    def run_diagnostics() -> Response:
        """Probe the local endpoint and upsert its live status in SQLite."""
        diag = collect_endpoint_diagnostics()
        upsert_local_asset(
            app.config["DB_PATH"],
            asset_id=diag["asset_id"],
            hostname=diag["hostname"],
            os_platform=diag["os_platform"],
            status=diag["status"],
        )
        return jsonify(diag)

    @app.get("/api/export/tickets.csv")
    def export_csv() -> Response:
        """Download all tickets as a CSV attachment."""
        csv_body = export_tickets_csv(app.config["DB_PATH"])
        return Response(
            csv_body,
            mimetype="text/csv",
            headers={"Content-Disposition": "attachment; filename=opstriage_tickets.csv"},
        )

    return app


if __name__ == "__main__":
    application = create_app()
    application.run(host="127.0.0.1", port=5050, debug=False)
