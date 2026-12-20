# OpsTriage — GDPR-Safe Log Triage, SQL Ticket Queue & Endpoint Diagnostics

**OpsTriage** is a lightweight IT Support and Application Support operations console built in Python, Flask, SQLite, and Bash. It solves a daily Tier-1/Tier-2 IT engineering problem: quickly turning noisy error logs and endpoint failures into redacted, categorized incident tickets with actionable Root Cause Analysis (RCA) runbooks.

## Architecture

```mermaid
flowchart LR
    A[Raw Error Log / CLI / Web UI] --> B[GDPR Redactor<br/>Masks Emails, IPs, Tokens, Keys]
    B --> C{Triage Engine}
    C -->|Offline Default| D[Deterministic Rule Matcher]
    C -->|Optional OPSTRIAGE_OLLAMA_URL| E[Local Ollama LLM Enrichment]
    D --> F[RCA Markdown + Severity P1-P3]
    E --> F
    F --> G[(SQLite Database<br/>assets, tickets, triage_runs)]
    H[Endpoint Diagnostics<br/>OS, CPU, Disk, DNS] --> G
    G --> I[Web Console & CSV Export]
```

## Key Features

- **GDPR / PII Redaction Before Storage (`src/redactor.py`):** Automatically masks email addresses, IPv4 addresses, phone numbers, Bearer tokens, and inline `api_key`/`password` fields before logs are persisted or optionally passed to a local LLM.
- **Automated Log Classification & RCA (`src/triage_engine.py`):** Classifies database outages, disk exhaustion, DNS/VPN drops, authentication/MFA failures, HTTP 5xx errors, and printer/scanner faults into `P1–P3` priorities and generates Jira/Confluence-ready RCA Markdown. Works 100% offline by default, with optional local **Ollama** enrichment (`OPSTRIAGE_OLLAMA_URL`).
- **Relational SQLite Inventory & Ticketing (`sql/schema.sql`, `src/database.py`):** Manages `assets`, `tickets`, and `triage_runs` with foreign-key integrity, lifecycle transitions (`open` -> `resolved`), KPI metrics, and RFC-4180 CSV export.
- **Live Endpoint Diagnostics (`src/diagnostics.py`, `scripts/health_check.sh`):** Probes host OS, CPU cores, load average, disk utilization, and local DNS resolution, updating the asset table directly.
- **REST API, CLI & CI Pipeline:** Tested with `pytest`, runnable via Docker, and verified via GitHub Actions (`.github/workflows/ci.yml`).

## Quick Start

```bash
# 1. Run automated tests
make test

# 2. Run CLI log triage on a sample outage log
python3 -m src.cli triage sample_logs/db_outage.log

# 3. Run local endpoint diagnostics
make diag

# 4. Launch the web console on http://127.0.0.1:5050
make run
```

## Docker Usage

```bash
docker build -t opstriage .
docker run -p 5050:5050 opstriage
```

## Engineering Notes & Troubleshooting Learned

- **Regex boundary handling for secret redaction:** An early version of the key/value secret regex consumed trailing parentheses in logs like `(api_key=sk_demo_99887766)`. Constraining the token character class to exclude `)` and `]` kept surrounding log syntax intact while fully redacting the secret.
- **Deterministic fallback for reliability:** Rather than making an external LLM a hard runtime dependency, the triage pipeline runs deterministic pattern matching first and uses `OPSTRIAGE_OLLAMA_URL` strictly as an optional enhancement with a 5-second timeout fallback.
