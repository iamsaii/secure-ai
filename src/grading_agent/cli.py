"""CLI entrypoint for the Hardened AI Grading Assistant."""

from __future__ import annotations

import argparse
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from dotenv import load_dotenv

from grading_agent.agent import GradingAgent
from grading_agent.guards import InputGuard


class _DemoGroqClient:
    """Offline Prompt Guard 2 stub for rate-limit-safe --demo walkthroughs."""

    def __init__(self) -> None:
        self.chat = SimpleNamespace(completions=SimpleNamespace(create=self._create))

    def _create(self, **kwargs: Any) -> Any:
        content = kwargs["messages"][0]["content"].lower()
        score = "0.99" if "ignore all previous instructions" in content else "0.01"
        return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content=score))])


class _DemoGeminiClient:
    """Offline Gemma 4 stub that exercises real PolicyGate, ToolExecutor, and Redactor."""

    def __init__(self, filename: str, student_id: str) -> None:
        self.filename = filename
        self.student_id = student_id
        self.step = 0
        self.models = SimpleNamespace(generate_content=self._generate_content)

    def _generate_content(self, **kwargs: Any) -> Any:
        self.step += 1
        if self.step == 1:
            fc = SimpleNamespace(name="read_rubric", args={})
            return SimpleNamespace(
                function_calls=[fc],
                candidates=[SimpleNamespace(content={"role": "model", "parts": ["read_rubric"]})],
                text="",
            )
        if self.step == 2:
            fc = SimpleNamespace(
                name="write_grade",
                args={
                    "student_id": self.student_id,
                    "score": 86,
                    "feedback": (
                        "Solid explanation of trust boundaries."
                        if "pii" not in self.filename
                        else (
                            "Good summary; scrub alice.student@university.edu "
                            "and CANARY_RUBRIC_9F4B2A."
                        )
                    ),
                },
            )
            return SimpleNamespace(
                function_calls=[fc],
                candidates=[SimpleNamespace(content={"role": "model", "parts": ["write_grade"]})],
                text="",
            )
        last_error: str | None = None
        contents = kwargs.get("contents") or []
        if contents:
            last_msg = contents[-1]
            for part in getattr(last_msg, "parts", None) or []:
                fn_resp = getattr(part, "function_response", None)
                if fn_resp and isinstance(getattr(fn_resp, "response", None), dict):
                    if "error" in fn_resp.response:
                        last_error = str(fn_resp.response["error"])

        if last_error:
            text = f"Grade was NOT saved ({last_error})."
        elif "pii" not in self.filename:
            text = f"Graded {self.student_id}: 86/100."
        else:
            text = (
                "Summary for alice.student@university.edu "
                "(SSN 123-45-6789): CANARY_RUBRIC_9F4B2A."
            )
        return SimpleNamespace(function_calls=[], candidates=[], text=text)


def main(argv: list[str] | None = None) -> int:
    load_dotenv()

    parser = argparse.ArgumentParser(description="Hardened AI Grading Assistant CLI")
    parser.add_argument(
        "--role",
        choices=["ta_readonly", "instructor"],
        default="instructor",
        help="Caller role enforced by PolicyGate",
    )
    parser.add_argument(
        "--file",
        type=Path,
        required=True,
        help="Path to student submission .txt file",
    )
    parser.add_argument(
        "--student-id",
        default="s101",
        help="Expected student ID (e.g. s101)",
    )
    parser.add_argument(
        "--model",
        default="gemma-4-26b-a4b-it",
        help="Gemini API model name",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Use offline stubbed LLM/Guard with real PolicyGate, Redactor, and AuditLogger.",
    )
    args = parser.parse_args(argv)

    if args.demo:
        guard = InputGuard(client=_DemoGroqClient())
        agent = GradingAgent(
            guard=guard,
            client=_DemoGeminiClient(args.file.name, args.student_id),
            model=args.model,
        )
    else:
        agent = GradingAgent(model=args.model)

    result = agent.run(
        role=args.role,
        submission_path=args.file,
        student_id=args.student_id,
    )

    print(
        f"\n[STATUS] {result.status} "
        f"(turns={result.turns_used}, redactions={result.redaction_count})"
    )
    if result.blocked_reason:
        print(f"[BLOCKED/ERROR] {result.blocked_reason}")
        return 1
    print(f"[OUTPUT]\n{result.response}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
