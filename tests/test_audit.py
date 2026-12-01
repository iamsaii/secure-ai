from __future__ import annotations

import json
from pathlib import Path

from grading_agent.audit import AuditLogger
from grading_agent.redactor import OutputRedactor


def test_audit_logger_redacts_before_writing_single_line_jsonl(tmp_path: Path) -> None:
    log_path = tmp_path / "logs" / "audit.jsonl"
    logger = AuditLogger(log_path=log_path, redactor=OutputRedactor(canary="CANARY_123"))

    logger.log(
        event_type="tool_block",
        role="ta_readonly",
        submission="essay.txt",
        tool_name="write_grade",
        reason="Leaked alice@uni.edu and CANARY_123\nFAKE_JSON_LINE",
    )

    lines = log_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    record = json.loads(lines[0])
    assert "alice@uni.edu" not in record["reason"]
    assert "CANARY_123" not in record["reason"]
    assert "[REDACTED_EMAIL]" in record["reason"]
    assert "[REDACTED_CANARY]" in record["reason"]
    assert record["redaction_count"] == 2
