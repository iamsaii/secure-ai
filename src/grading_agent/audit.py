"""Append-only JSONL audit logger with pre-write redaction."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from grading_agent.redactor import OutputRedactor


class AuditLogger:
    """Records allow, block, redact, and error decisions safely to JSONL."""

    def __init__(
        self,
        log_path: Path = Path("logs/audit.jsonl"),
        redactor: OutputRedactor | None = None,
    ) -> None:
        self.log_path = log_path
        self.redactor = redactor or OutputRedactor()

    def log(
        self,
        event_type: str,
        role: str,
        submission: str,
        tool_name: str | None = None,
        reason: str = "",
        redaction_count: int = 0,
        redacted_categories: list[str] | None = None,
        extra: dict[str, Any] | None = None,
    ) -> None:
        """Redact string fields and append a single-line JSON record."""
        self.log_path.parent.mkdir(parents=True, exist_ok=True)

        reason_res = self.redactor.redact(reason)
        sub_res = self.redactor.redact(submission)
        cats = list(redacted_categories or [])
        for cat in reason_res.redacted_categories + sub_res.redacted_categories:
            if cat not in cats:
                cats.append(cat)

        total_redactions = redaction_count + reason_res.redaction_count + sub_res.redaction_count

        record: dict[str, Any] = {
            "timestamp": datetime.now(UTC).isoformat(),
            "event_type": event_type,
            "role": role,
            "submission": sub_res.text,
            "tool_name": tool_name,
            "reason": reason_res.text,
            "redaction_count": total_redactions,
            "redacted_categories": cats,
        }
        if extra:
            sanitized_extra: dict[str, Any] = {}
            for key, value in extra.items():
                if isinstance(value, str):
                    sanitized_extra[key] = self.redactor.redact(value).text
                else:
                    sanitized_extra[key] = value
            record["extra"] = sanitized_extra

        with self.log_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=True) + "\n")
