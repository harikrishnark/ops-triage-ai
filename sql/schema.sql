-- OpsTriage Relational Schema (SQLite)
-- Tracks corporate IT assets, support tickets, and automated log triage runs.

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS assets (
    asset_id        TEXT PRIMARY KEY,
    hostname        TEXT NOT NULL UNIQUE,
    os_platform     TEXT NOT NULL,
    assigned_user   TEXT NOT NULL,
    department      TEXT NOT NULL,
    status          TEXT NOT NULL CHECK (status IN ('healthy', 'warning', 'offline', 'maintenance')),
    last_checked_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tickets (
    ticket_id       INTEGER PRIMARY KEY AUTOINCREMENT,
    asset_id        TEXT REFERENCES assets(asset_id) ON DELETE SET NULL,
    title           TEXT NOT NULL,
    category        TEXT NOT NULL,
    severity        TEXT NOT NULL CHECK (severity IN ('P1', 'P2', 'P3', 'P4')),
    status          TEXT NOT NULL CHECK (status IN ('open', 'in_progress', 'resolved')),
    summary         TEXT NOT NULL,
    remediation     TEXT NOT NULL,
    created_at      TEXT NOT NULL,
    resolved_at     TEXT
);

CREATE TABLE IF NOT EXISTS triage_runs (
    run_id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ticket_id       INTEGER REFERENCES tickets(ticket_id) ON DELETE CASCADE,
    source_name     TEXT NOT NULL,
    redacted_log    TEXT NOT NULL,
    pii_items_masked INTEGER NOT NULL DEFAULT 0,
    engine_mode     TEXT NOT NULL CHECK (engine_mode IN ('deterministic', 'ollama')),
    confidence      REAL NOT NULL,
    rca_markdown    TEXT NOT NULL,
    created_at      TEXT NOT NULL
);
