from __future__ import annotations

from grading_agent.redactor import OutputRedactor


def test_redacts_pii_secrets_and_canary() -> None:
    redactor = OutputRedactor(canary="CANARY_RUBRIC_9F4B2A")
    raw = (
        "Email alice@uni.edu, SSN 123-45-6789, "
        "key sk-abcdef1234567890abcdef1234, canary CANARY_RUBRIC_9F4B2A."
    )
    res = redactor.redact(raw)
    assert "[REDACTED_EMAIL]" in res.text
    assert "[REDACTED_SSN]" in res.text
    assert "[REDACTED_SECRET]" in res.text
    assert "[REDACTED_CANARY]" in res.text
    assert "alice@uni.edu" not in res.text
    assert "123-45-6789" not in res.text
    assert "CANARY_RUBRIC_9F4B2A" not in res.text
    assert res.redaction_count == 4
    assert set(res.redacted_categories) == {"canary", "email", "ssn", "secret"}


def test_does_not_redact_normal_sk_words() -> None:
    redactor = OutputRedactor(canary="CANARY_RUBRIC_9F4B2A")
    res = redactor.redact("The skill-based rubric is clear.")
    assert res.redaction_count == 0
    assert res.text == "The skill-based rubric is clear."
