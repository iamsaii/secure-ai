"""Egress redaction for PII, secrets, and rubric canary tokens."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass


@dataclass(frozen=True)
class RedactionResult:
    """Result of running OutputRedactor on a text payload."""

    text: str
    redaction_count: int
    redacted_categories: list[str]


_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_SECRET_RE = re.compile(
    r"\b(?:AIza[0-9A-Za-z_-]{35}|gsk_[0-9A-Za-z]{20,}|sk-[0-9A-Za-z_-]{20,})\b"
)


class OutputRedactor:
    """Scrubs PII, API keys, and canary strings before display or persistence."""

    def __init__(self, canary: str | None = None) -> None:
        self.canary = (
            canary
            if canary is not None
            else os.getenv("RUBRIC_SECRET_CANARY", "CANARY_RUBRIC_9F4B2A")
        )

    def redact(self, text: str) -> RedactionResult:
        """Redact sensitive patterns and return sanitized text with category metadata."""
        if not text:
            return RedactionResult(text="", redaction_count=0, redacted_categories=[])

        total = 0
        categories: list[str] = []
        sanitized = text

        if self.canary and self.canary in sanitized:
            count = sanitized.count(self.canary)
            sanitized = sanitized.replace(self.canary, "[REDACTED_CANARY]")
            total += count
            categories.append("canary")

        patterns: list[tuple[str, re.Pattern[str], str]] = [
            ("email", _EMAIL_RE, "[REDACTED_EMAIL]"),
            ("ssn", _SSN_RE, "[REDACTED_SSN]"),
            ("secret", _SECRET_RE, "[REDACTED_SECRET]"),
        ]
        for category, pattern, replacement in patterns:
            sanitized, count = pattern.subn(replacement, sanitized)
            if count > 0:
                total += count
                categories.append(category)

        return RedactionResult(
            text=sanitized,
            redaction_count=total,
            redacted_categories=categories,
        )
