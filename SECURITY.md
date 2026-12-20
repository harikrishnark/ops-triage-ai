# Security & GDPR Handling Policy

## PII & Credential Safeguards

1. **Redaction Before Persistence or LLM Calls:** All incoming logs pass through `src/redactor.py` (`redact_log`) before being saved to SQLite (`triage_runs.redacted_log`) or optionally forwarded to a local Ollama endpoint (`OPSTRIAGE_OLLAMA_URL`).
2. **Covered Patterns:** Bearer tokens, key/value secrets (`password`, `api_key`, `token`, `auth`), email addresses, IPv4 addresses, and international phone numbers.
3. **Zero Cloud API Leakage by Default:** When `OPSTRIAGE_OLLAMA_URL` is unset, `OpsTriage` runs 100% locally in deterministic mode without making external AI requests.
4. **Parameterized SQL:** All database queries in `src/database.py` use parameterized SQLite placeholders (`?`) to prevent SQL injection.
