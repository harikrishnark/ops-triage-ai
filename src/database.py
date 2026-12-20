"""SQLite persistence layer for IT assets, support tickets, and triage history."""

from __future__ import annotations

import csv
import io
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SCHEMA_PATH = PROJECT_ROOT / "sql" / "schema.sql"
DEFAULT_DB_PATH = PROJECT_ROOT / "opstriage.db"


def utc_now_iso() -> str:
    """Return an ISO-8601 UTC timestamp string."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@contextmanager
def get_connection(db_path: Path | str = DEFAULT_DB_PATH) -> Iterator[sqlite3.Connection]:
    """Open a SQLite connection with foreign keys and Row factory enabled."""
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(db_path: Path | str = DEFAULT_DB_PATH, seed: bool = True) -> None:
    """Create tables from schema.sql and optionally populate initial sample records."""
    schema_sql = SCHEMA_PATH.read_text(encoding="utf-8")
    with get_connection(db_path) as conn:
        conn.executescript(schema_sql)
        if seed:
            _seed_initial_data(conn)


def _seed_initial_data(conn: sqlite3.Connection) -> None:
    """Insert realistic corporate IT assets and tickets if tables are empty."""
    existing = conn.execute("SELECT COUNT(*) FROM assets").fetchone()[0]
    if existing > 0:
        return

    now = utc_now_iso()
    sample_assets = [
        ("AST-BER-001", "macbook-pro-ber01", "macOS Sequoia 15.1", "Lukas Weber", "Engineering", "healthy", now),
        ("AST-BER-002", "win11-fin-014", "Windows 11 Pro 24H2", "Hannah Becker", "Finance", "warning", now),
        ("AST-BER-003", "ubuntu-app-srv01", "Ubuntu 24.04 LTS", "Platform Services", "IT Ops", "healthy", now),
        ("AST-BER-004", "zebra-term-08", "Linux Embedded", "Warehouse Dock B", "Logistics", "maintenance", now),
    ]
    conn.executemany(
        """
        INSERT INTO assets (asset_id, hostname, os_platform, assigned_user, department, status, last_checked_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        sample_assets,
    )

    sample_tickets = [
        (
            "AST-BER-002",
            "VPN & DNS resolution failure on Finance workstation",
            "Network / DNS",
            "P2",
            "open",
            "Client receives SERVFAIL / timeout reaching internal ERP hostname after DHCP lease renewal.",
            "Flush local DNS cache, verify DHCP Option 6 DNS server, and inspect split-tunnel VPN routes.",
            now,
            None,
        ),
        (
            "AST-BER-004",
            "Barcode terminal print queue stalled in Dock B",
            "Peripherals / Printing",
            "P2",
            "in_progress",
            "Thermal label spooler stopped responding after Static IP lease conflict.",
            "Verify Static IP reservation on VLAN 20, restart CUPS spooler, and run test label calibration.",
            now,
            None,
        ),
        (
            "AST-BER-003",
            "Automated Postgres backup disk threshold warning",
            "Storage / Disk",
            "P3",
            "resolved",
            "Backup volume /var/backups crossed 88% utilization during nightly pg_dump rotation.",
            "Prune expired snapshots older than 14 days and enable compressed retention policy.",
            now,
            now,
        ),
    ]
    conn.executemany(
        """
        INSERT INTO tickets (asset_id, title, category, severity, status, summary, remediation, created_at, resolved_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        sample_tickets,
    )


def create_ticket_with_triage(
    db_path: Path | str,
    *,
    asset_id: str | None,
    source_name: str,
    title: str,
    category: str,
    severity: str,
    summary: str,
    remediation: str,
    redacted_log: str,
    pii_items_masked: int,
    engine_mode: str,
    confidence: float,
    rca_markdown: str,
) -> int:
    """Persist a new support ticket alongside its linked log triage audit record."""
    now = utc_now_iso()
    with get_connection(db_path) as conn:
        valid_asset = None
        if asset_id:
            row = conn.execute("SELECT asset_id FROM assets WHERE asset_id = ?", (asset_id,)).fetchone()
            if row:
                valid_asset = row["asset_id"]

        cursor = conn.execute(
            """
            INSERT INTO tickets (asset_id, title, category, severity, status, summary, remediation, created_at, resolved_at)
            VALUES (?, ?, ?, ?, 'open', ?, ?, ?, NULL)
            """,
            (valid_asset, title, category, severity, summary, remediation, now),
        )
        ticket_id = int(cursor.lastrowid)

        conn.execute(
            """
            INSERT INTO triage_runs (
                ticket_id, source_name, redacted_log, pii_items_masked,
                engine_mode, confidence, rca_markdown, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (ticket_id, source_name, redacted_log, pii_items_masked, engine_mode, confidence, rca_markdown, now),
        )
        return ticket_id


def update_ticket_status(db_path: Path | str, ticket_id: int, new_status: str) -> bool:
    """Transition ticket status ('open', 'in_progress', 'resolved') and stamp resolved_at."""
    if new_status not in {"open", "in_progress", "resolved"}:
        raise ValueError(f"Unsupported ticket status: {new_status}")

    resolved_at = utc_now_iso() if new_status == "resolved" else None
    with get_connection(db_path) as conn:
        cur = conn.execute(
            "UPDATE tickets SET status = ?, resolved_at = ? WHERE ticket_id = ?",
            (new_status, resolved_at, ticket_id),
        )
        return cur.rowcount > 0


def upsert_local_asset(
    db_path: Path | str,
    *,
    asset_id: str,
    hostname: str,
    os_platform: str,
    status: str,
) -> None:
    """Register or update the live workstation entry after running diagnostics."""
    now = utc_now_iso()
    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO assets (asset_id, hostname, os_platform, assigned_user, department, status, last_checked_at)
            VALUES (?, ?, ?, 'Local Operator', 'IT Support', ?, ?)
            ON CONFLICT(asset_id) DO UPDATE SET
                hostname = excluded.hostname,
                os_platform = excluded.os_platform,
                status = excluded.status,
                last_checked_at = excluded.last_checked_at
            """,
            (asset_id, hostname, os_platform, status, now),
        )


def list_assets(db_path: Path | str = DEFAULT_DB_PATH) -> list[dict[str, Any]]:
    """Return all managed IT assets ordered by asset ID."""
    with get_connection(db_path) as conn:
        rows = conn.execute("SELECT * FROM assets ORDER BY asset_id ASC").fetchall()
        return [dict(r) for r in rows]


def list_tickets(
    db_path: Path | str = DEFAULT_DB_PATH,
    severity: str | None = None,
    status: str | None = None,
) -> list[dict[str, Any]]:
    """Return support tickets joined with asset hostnames and latest triage metadata."""
    filters: list[str] = []
    params: list[Any] = []
    if severity:
        filters.append("t.severity = ?")
        params.append(severity)
    if status:
        filters.append("t.status = ?")
        params.append(status)

    where_clause = f"WHERE {' AND '.join(filters)}" if filters else ""
    query = f"""
        SELECT
            t.*,
            COALESCE(a.hostname, 'Unassigned') AS hostname,
            COALESCE(a.department, '-') AS department,
            tr.engine_mode,
            tr.pii_items_masked,
            tr.rca_markdown
        FROM tickets t
        LEFT JOIN assets a ON t.asset_id = a.asset_id
        LEFT JOIN triage_runs tr ON tr.run_id = (
            SELECT MAX(run_id) FROM triage_runs WHERE ticket_id = t.ticket_id
        )
        {where_clause}
        ORDER BY
            CASE t.status WHEN 'open' THEN 1 WHEN 'in_progress' THEN 2 ELSE 3 END,
            CASE t.severity WHEN 'P1' THEN 1 WHEN 'P2' THEN 2 WHEN 'P3' THEN 3 ELSE 4 END,
            t.ticket_id DESC
    """
    with get_connection(db_path) as conn:
        rows = conn.execute(query, params).fetchall()
        return [dict(r) for r in rows]


def get_dashboard_metrics(db_path: Path | str = DEFAULT_DB_PATH) -> dict[str, Any]:
    """Compute summary counts by status, severity, and PII items safeguarded."""
    with get_connection(db_path) as conn:
        status_rows = conn.execute(
            "SELECT status, COUNT(*) AS cnt FROM tickets GROUP BY status"
        ).fetchall()
        sev_rows = conn.execute(
            "SELECT severity, COUNT(*) AS cnt FROM tickets WHERE status != 'resolved' GROUP BY severity"
        ).fetchall()
        pii_total = conn.execute(
            "SELECT COALESCE(SUM(pii_items_masked), 0) FROM triage_runs"
        ).fetchone()[0]
        asset_count = conn.execute("SELECT COUNT(*) FROM assets").fetchone()[0]

    by_status = {row["status"]: row["cnt"] for row in status_rows}
    by_sev = {row["severity"]: row["cnt"] for row in sev_rows}
    return {
        "total_tickets": sum(by_status.values()),
        "open_tickets": by_status.get("open", 0) + by_status.get("in_progress", 0),
        "resolved_tickets": by_status.get("resolved", 0),
        "critical_open": by_sev.get("P1", 0),
        "high_open": by_sev.get("P2", 0),
        "asset_count": asset_count,
        "pii_masked_total": int(pii_total),
    }


def export_tickets_csv(db_path: Path | str = DEFAULT_DB_PATH) -> str:
    """Serialize joined tickets into RFC-4180 CSV text for Excel or Jira import."""
    rows = list_tickets(db_path)
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        ["ticket_id", "asset_id", "hostname", "title", "category", "severity", "status", "summary", "remediation", "created_at", "resolved_at"]
    )
    for row in rows:
        writer.writerow(
            [
                row["ticket_id"],
                row["asset_id"] or "",
                row["hostname"],
                row["title"],
                row["category"],
                row["severity"],
                row["status"],
                row["summary"],
                row["remediation"],
                row["created_at"],
                row["resolved_at"] or "",
            ]
        )
    return output.getvalue()
