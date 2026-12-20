"""Automated test suite for OpsTriage."""

from __future__ import annotations

from pathlib import Path

import pytest

from src.app import create_app
from src.database import export_tickets_csv, get_dashboard_metrics, init_db, list_tickets
from src.diagnostics import collect_endpoint_diagnostics
from src.redactor import redact_log
from src.triage_engine import analyze_log


def test_redact_log_masks_sensitive_fields() -> None:
    raw = (
        "Failed auth for user=jane.doe@company.de ip=10.24.8.15 "
        "Authorization: Bearer abcdef123456 (api_key=sk_test_999) phone=+49 176 84797776"
    )
    res = redact_log(raw)
    assert "jane.doe@company.de" not in res.redacted_text
    assert "10.24.8.15" not in res.redacted_text
    assert "abcdef123456" not in res.redacted_text
    assert "sk_test_999" not in res.redacted_text
    assert "(api_key=[REDACTED_SECRET])" in res.redacted_text
    assert "84797776" not in res.redacted_text
    assert res.masked_count >= 5


def test_triage_engine_classifies_db_and_masks_pii() -> None:
    raw = "ERROR OperationalError: FATAL: too many clients from 192.168.1.44 user=admin@corp.de"
    out = analyze_log(raw, source_name="db.log")
    assert out.severity == "P1"
    assert out.category == "Database / Connectivity"
    assert out.engine_mode == "deterministic"
    assert out.pii_items_masked >= 2
    assert "192.168.1.44" not in out.rca_markdown
    assert "## Incident RCA" in out.rca_markdown


def test_triage_engine_rejects_blank_input() -> None:
    with pytest.raises(ValueError):
        analyze_log("   \n  ")


def test_database_seed_metrics_and_csv(tmp_path: Path) -> None:
    db_file = tmp_path / "test.db"
    init_db(db_file, seed=True)
    metrics = get_dashboard_metrics(db_file)
    assert metrics["asset_count"] == 4
    assert metrics["total_tickets"] == 3
    csv_text = export_tickets_csv(db_file)
    assert "ticket_id,asset_id,hostname" in csv_text
    assert "win11-fin-014" in csv_text


def test_diagnostics_collects_local_metrics() -> None:
    diag = collect_endpoint_diagnostics()
    assert diag["hostname"]
    assert diag["cpu_cores"] >= 1
    assert diag["disk_total_gb"] > 0
    assert diag["status"] in {"healthy", "warning"}


def test_flask_api_end_to_end(tmp_path: Path) -> None:
    db_file = tmp_path / "api_test.db"
    app = create_app(db_path=db_file)
    client = app.test_client()

    assert client.get("/api/health").status_code == 200
    assert client.get("/").status_code == 200

    bad = client.post("/api/triage", json={"raw_log": ""})
    assert bad.status_code == 400

    created = client.post(
        "/api/triage",
        json={
            "raw_log": "ERROR Temporary failure in name resolution (SERVFAIL) host 10.0.1.9",
            "source_name": "dns.log",
            "asset_id": "AST-BER-001",
        },
    )
    assert created.status_code == 201
    body = created.get_json()
    assert body["severity"] == "P2"
    assert body["category"] == "Network / DNS"
    assert body["pii_items_masked"] >= 1
    ticket_id = body["ticket_id"]

    patched = client.patch(f"/api/tickets/{ticket_id}", json={"status": "resolved"})
    assert patched.status_code == 200

    resolved_list = list_tickets(db_file, status="resolved")
    assert any(t["ticket_id"] == ticket_id for t in resolved_list)

    diag_res = client.post("/api/diagnostics")
    assert diag_res.status_code == 200
    assert diag_res.get_json()["hostname"]

    csv_res = client.get("/api/export/tickets.csv")
    assert csv_res.status_code == 200
    assert "text/csv" in csv_res.content_type
