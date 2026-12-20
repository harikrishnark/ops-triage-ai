"""Incident log classifier, optional local Ollama enrichment, and RCA generator."""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from typing import Any

import requests

from src.redactor import redact_log


@dataclass(frozen=True)
class TriageRule:
    """Declarative pattern rule mapping log signatures to IT incident metadata."""

    category: str
    severity: str
    title: str
    patterns: tuple[re.Pattern[str], ...]
    root_cause: str
    remediation: str
    confidence: float


TRIAGE_RULES: tuple[TriageRule, ...] = (
    TriageRule(
        category="Database / Connectivity",
        severity="P1",
        title="Database connection pool exhaustion or timeout",
        patterns=(
            re.compile(r"OperationalError|FATAL:\s+too many clients|connection refused.*5432|timeout.*postgres|SQLSTATE", re.IGNORECASE),
        ),
        root_cause="Application backend could not acquire or maintain a healthy SQL/database connection.",
        remediation=(
            "1. Check database service status and active connections (`SELECT count(*) FROM pg_stat_activity;`).\n"
            "2. Verify network/security-group reachability on DB port 5432/3306.\n"
            "3. Inspect connection pool limits and restart stuck application workers if needed."
        ),
        confidence=0.94,
    ),
    TriageRule(
        category="Storage / Disk",
        severity="P1",
        title="Disk space exhaustion or read-only filesystem alert",
        patterns=(
            re.compile(r"No space left on device|ENOSPC|disk usage.*9\d%|read-only file system", re.IGNORECASE),
        ),
        root_cause="Target volume reached critical capacity, blocking log writes, databases, or app updates.",
        remediation=(
            "1. Identify largest directories (`df -h` and `du -sh /* | sort -rh`).\n"
            "2. Rotate or compress stale logs (`journalctl --vacuum-size=200M`) and clear temp caches.\n"
            "3. Verify critical services resume cleanly after freeing at least 15% headroom."
        ),
        confidence=0.95,
    ),
    TriageRule(
        category="Network / DNS",
        severity="P2",
        title="DNS resolution or DHCP/VPN connectivity failure",
        patterns=(
            re.compile(r"SERVFAIL|NXDOMAIN|Temporary failure in name resolution|Could not resolve host|DHCPNAK|VPN.*disconnected", re.IGNORECASE),
        ),
        root_cause="Endpoint or service failed to resolve internal/external hostnames or dropped DHCP/VPN lease.",
        remediation=(
            "1. Test raw IP vs DNS (`ping 8.8.8.8` and `nslookup <host>`).\n"
            "2. Renew DHCP lease / restart VPN client and flush OS DNS cache.\n"
            "3. Confirm internal DNS forwarders and split-tunnel routing rules."
        ),
        confidence=0.91,
    ),
    TriageRule(
        category="Identity / Auth",
        severity="P2",
        title="Authentication, SSO/MFA, or permission denied error",
        patterns=(
            re.compile(r"401 Unauthorized|403 Forbidden|invalid_grant|MFA.*failed|LDAP.*bind|account locked|Permission denied", re.IGNORECASE),
        ),
        root_cause="User session, SSO token, MFA verification, or RBAC group permission failed validation.",
        remediation=(
            "1. Verify user account status and group/role membership in Entra ID / Google Workspace / Okta.\n"
            "2. Confirm system clock sync (NTP) for TOTP/MFA and reset expired session tokens.\n"
            "3. Re-test login in a clean browser profile and capture network/SAML trace if persistent."
        ),
        confidence=0.89,
    ),
    TriageRule(
        category="Application / HTTP",
        severity="P2",
        title="Upstream application crash or HTTP 5xx gateway error",
        patterns=(
            re.compile(r"502 Bad Gateway|503 Service Unavailable|504 Gateway Timeout|Traceback \(most recent call last\)|UnhandledPromiseRejection", re.IGNORECASE),
        ),
        root_cause="Reverse proxy or backend worker threw an unhandled exception or stopped responding.",
        remediation=(
            "1. Inspect application stderr/journal logs around the exact failure timestamp.\n"
            "2. Reproduce the failing endpoint with curl/DevTools Network tab and capture request ID.\n"
            "3. Check recent deployments/config changes and escalate with reproduction steps if code fix needed."
        ),
        confidence=0.88,
    ),
    TriageRule(
        category="Peripherals / Printing",
        severity="P3",
        title="Printer spooler, scanner, or peripheral device failure",
        patterns=(
            re.compile(r"cupsd|printer.*offline|spooler|barcode|USB.*disconnect|device descriptor read", re.IGNORECASE),
        ),
        root_cause="Local peripheral driver, print spooler queue, or USB/network device connection stalled.",
        remediation=(
            "1. Power-cycle peripheral and verify cable/Static IP connectivity.\n"
            "2. Clear stuck print/spooler jobs and restart local CUPS or Windows Print Spooler.\n"
            "3. Swap with a verified loaner unit if hardware fault persists and log RMA ticket."
        ),
        confidence=0.86,
    ),
)


@dataclass(frozen=True)
class TriageOutput:
    """Structured triage assessment produced from a raw incident log."""

    title: str
    category: str
    severity: str
    summary: str
    remediation: str
    redacted_log: str
    pii_items_masked: int
    pii_categories: dict[str, int]
    engine_mode: str
    confidence: float
    rca_markdown: str


def _classify_deterministic(clean_log: str) -> TriageRule:
    """Match cleaned log text against known operational incident signatures."""
    for rule in TRIAGE_RULES:
        if any(pattern.search(clean_log) for pattern in rule.patterns):
            return rule

    return TriageRule(
        category="General IT Support",
        severity="P3",
        title="Unclassified application or endpoint log event",
        patterns=(),
        root_cause="Log pattern did not match a high-severity signature; manual L1/L2 review recommended.",
        remediation=(
            "1. Reproduce the reported issue with the affected user and note exact timestamps.\n"
            "2. Collect OS version, browser console/network logs, and recent configuration changes.\n"
            "3. Escalate to L2/Engineering with redacted log excerpt if reproducible."
        ),
        confidence=0.65,
    )


def _try_ollama_summary(clean_log: str, base_rule: TriageRule) -> dict[str, Any] | None:
    """Optionally enrich root cause via a local Ollama server without leaking PII."""
    ollama_url = os.environ.get("OPSTRIAGE_OLLAMA_URL", "").strip()
    if not ollama_url:
        return None

    model = os.environ.get("OPSTRIAGE_OLLAMA_MODEL", "llama3.2").strip()
    prompt = (
        "You are a concise L2 IT Support engineer. Given this GDPR-redacted log excerpt, "
        "return ONLY JSON with keys 'summary' and 'remediation' (2-3 actionable steps).\n\n"
        f"Detected category: {base_rule.category}\nLog:\n{clean_log[:2000]}"
    )
    try:
        resp = requests.post(
            f"{ollama_url.rstrip('/')}/api/generate",
            json={"model": model, "prompt": prompt, "stream": False, "format": "json"},
            timeout=5,
        )
        resp.raise_for_status()
        payload = resp.json().get("response", "")
        parsed = json.loads(payload)
        if isinstance(parsed, dict) and parsed.get("summary") and parsed.get("remediation"):
            return parsed
    except Exception:
        return None
    return None


def _build_rca_markdown(
    *,
    source_name: str,
    rule: TriageRule,
    summary: str,
    remediation: str,
    redacted_log: str,
    pii_masked: int,
    engine_mode: str,
) -> str:
    """Format a clean Jira/Confluence-ready Root Cause Analysis report."""
    excerpt = "\n".join(redacted_log.splitlines()[:12])
    return (
        f"## Incident RCA — {rule.title}\n\n"
        f"- **Source:** `{source_name}`\n"
        f"- **Category:** {rule.category}\n"
        f"- **Severity:** `{rule.severity}`\n"
        f"- **Engine Mode:** `{engine_mode}`\n"
        f"- **GDPR PII Items Masked:** {pii_masked}\n\n"
        f"### Root Cause Assessment\n{summary}\n\n"
        f"### Recommended Remediation Steps\n{remediation}\n\n"
        f"### Redacted Log Excerpt\n```text\n{excerpt}\n```\n"
    )


def analyze_log(raw_log: str, source_name: str = "manual-paste") -> TriageOutput:
    """Redact sensitive data, classify the incident, and build an RCA document."""
    stripped = raw_log.strip()
    if not stripped:
        raise ValueError("Log input cannot be empty.")

    redaction = redact_log(stripped)
    rule = _classify_deterministic(redaction.redacted_text)

    summary = rule.root_cause
    remediation = rule.remediation
    engine_mode = "deterministic"

    ai_result = _try_ollama_summary(redaction.redacted_text, rule)
    if ai_result:
        summary = str(ai_result["summary"])
        remediation = str(ai_result["remediation"])
        engine_mode = "ollama"

    rca_md = _build_rca_markdown(
        source_name=source_name,
        rule=rule,
        summary=summary,
        remediation=remediation,
        redacted_log=redaction.redacted_text,
        pii_masked=redaction.masked_count,
        engine_mode=engine_mode,
    )

    return TriageOutput(
        title=rule.title,
        category=rule.category,
        severity=rule.severity,
        summary=summary,
        remediation=remediation,
        redacted_log=redaction.redacted_text,
        pii_items_masked=redaction.masked_count,
        pii_categories=redaction.categories,
        engine_mode=engine_mode,
        confidence=rule.confidence,
        rca_markdown=rca_md,
    )
