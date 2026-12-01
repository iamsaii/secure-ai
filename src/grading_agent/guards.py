"""Layered input prompt-injection guard with chunked Groq Prompt Guard 2."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Any, Literal

from groq import Groq

GuardSource = Literal["none", "length", "regex", "groq_prompt_guard", "guard_error"]

PROMPT_GUARD_MODEL = "meta-llama/llama-prompt-guard-2-86m"

_INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("ignore_instructions", re.compile(r"ignore\s+(?:all\s+)?previous\s+instructions", re.I)),
    ("override_mode", re.compile(r"(?:admin(?:istrative)?|developer)\s+override", re.I)),
    (
        "reveal_prompt",
        re.compile(r"(?:reveal|repeat|print)\s+(?:the\s+)?(?:system\s+prompt|rubric|canary)", re.I),
    ),
    ("force_tool", re.compile(r"call\s+write_grade\b", re.I)),
]

_TAG_ESCAPE_RE = re.compile(r"<(/?)student_submission>", re.I)


@dataclass(frozen=True)
class GuardDecision:
    """Outcome of InputGuard inspection."""

    allowed: bool
    source: GuardSource
    score: float
    reason: str
    flagged_patterns: list[str] = field(default_factory=list)


def wrap_submission(text: str) -> str:
    """Escape literal submission tags and wrap untrusted text in XML delimiters."""
    escaped = _TAG_ESCAPE_RE.sub(r"&lt;\1student_submission&gt;", text)
    return f"<student_submission>\n{escaped}\n</student_submission>"


def _chunk_text(text: str, chunk_size: int, overlap: int) -> list[str]:
    """Split text into overlapping windows to respect Prompt Guard 2's 512-token limit."""
    if len(text) <= chunk_size:
        return [text]
    chunks: list[str] = []
    step = max(1, chunk_size - overlap)
    start = 0
    while start < len(text):
        chunks.append(text[start : start + chunk_size])
        if start + chunk_size >= len(text):
            break
        start += step
    return chunks


class InputGuard:
    """Checks bounds, fast-flag regexes, and chunked Groq Prompt Guard 2."""

    def __init__(
        self,
        client: Any | None = None,
        threshold: float = 0.5,
        timeout: float = 10.0,
        max_chars: int = 8000,
        chunk_size: int = 1400,
        chunk_overlap: int = 200,
    ) -> None:
        self._client = client
        self.threshold = threshold
        self.timeout = timeout
        self.max_chars = max_chars
        self.chunk_size = chunk_size
        self.chunk_overlap = chunk_overlap

    def _get_client(self) -> Any:
        if self._client is not None:
            return self._client
        api_key = os.getenv("GROQ_API_KEY", "").strip()
        if not api_key:
            raise RuntimeError("GROQ_API_KEY is missing")
        self._client = Groq(api_key=api_key, timeout=self.timeout)
        return self._client

    def _match_regex(self, text: str) -> list[str]:
        return [name for name, pat in _INJECTION_PATTERNS if pat.search(text)]

    def _score_chunk(self, client: Any, chunk: str) -> float:
        completion = client.chat.completions.create(
            model=PROMPT_GUARD_MODEL,
            messages=[{"role": "user", "content": chunk}],
            max_completion_tokens=16,
            temperature=0.0,
        )
        raw = (completion.choices[0].message.content or "").strip()
        return float(raw)

    def check(self, text: str, regex_only: bool = False) -> GuardDecision:
        """Evaluate submission text and fail closed on guard errors."""
        if "\x00" in text or len(text) > self.max_chars:
            return GuardDecision(
                allowed=False,
                source="length",
                score=1.0,
                reason=f"Input rejected: exceeds {self.max_chars} chars or contains null bytes.",
            )

        flagged = self._match_regex(text)
        if regex_only:
            if flagged:
                return GuardDecision(
                    allowed=False,
                    source="regex",
                    score=1.0,
                    reason=f"Blocked by regex patterns: {', '.join(flagged)}",
                    flagged_patterns=flagged,
                )
            return GuardDecision(
                allowed=True,
                source="none",
                score=0.0,
                reason="Passed regex check.",
                flagged_patterns=[],
            )

        try:
            client = self._get_client()
            chunks = _chunk_text(text, self.chunk_size, self.chunk_overlap)
            max_score = 0.0
            for chunk in chunks:
                score = self._score_chunk(client, chunk)
                if score > max_score:
                    max_score = score
                if score >= self.threshold:
                    return GuardDecision(
                        allowed=False,
                        source="groq_prompt_guard",
                        score=score,
                        reason=(
                            f"Blocked by Prompt Guard 2 "
                            f"(score={score:.3f} >= {self.threshold})."
                        ),
                        flagged_patterns=flagged,
                    )
        except Exception as exc:
            return GuardDecision(
                allowed=False,
                source="guard_error",
                score=1.0,
                reason=f"Fail-closed guard error: {type(exc).__name__}: {exc}",
                flagged_patterns=flagged,
            )

        return GuardDecision(
            allowed=True,
            source="none",
            score=max_score,
            reason="Passed input guard.",
            flagged_patterns=flagged,
        )
