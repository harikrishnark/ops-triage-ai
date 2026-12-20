"""GDPR-conscious PII and secret redaction for support logs."""

from __future__ import annotations

import re
from dataclasses import dataclass

# Ordered from most specific tokens to general patterns so partial matches do not leak secrets.
REDACTION_RULES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "bearer_token",
        re.compile(r"(Bearer\s+)[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE),
        r"\1[REDACTED_TOKEN]",
    ),
    (
        "kv_secret",
        re.compile(
            r"\b(password|passwd|pwd|secret|api_key|apikey|token|auth)\s*[:=]\s*['\"]?[^\s,;'\")\]]+['\"]?",
            re.IGNORECASE,
        ),
        r"\1=[REDACTED_SECRET]",
    ),
    (
        "email",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "[REDACTED_EMAIL]",
    ),
    (
        "ipv4",
        re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"),
        "[REDACTED_IP]",
    ),
    (
        "phone",
        re.compile(r"(?:\+\d{1,3}[\s-]?)?(?:\(?\d{2,4}\)?[\s-]?)\d{3,4}[\s-]?\d{3,5}\b"),
        "[REDACTED_PHONE]",
    ),
)


@dataclass(frozen=True)
class RedactionResult:
    """Output of PII masking containing clean text and masking count."""

    redacted_text: str
    masked_count: int
    categories: dict[str, int]


def redact_log(raw_text: str) -> RedactionResult:
    """Mask common PII and credential patterns before storing or analyzing logs."""
    if not raw_text:
        return RedactionResult(redacted_text="", masked_count=0, categories={})

    cleaned = raw_text
    total_masked = 0
    counts: dict[str, int] = {}

    for name, pattern, replacement in REDACTION_RULES:
        cleaned, hits = pattern.subn(replacement, cleaned)
        if hits:
            counts[name] = hits
            total_masked += hits

    return RedactionResult(
        redacted_text=cleaned,
        masked_count=total_masked,
        categories=counts,
    )
