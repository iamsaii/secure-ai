"""Local JSON tool backend invoked only after PolicyGate approval."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

from pydantic import BaseModel

from grading_agent.policy import WriteGradeArgs
from grading_agent.redactor import OutputRedactor


class ToolExecutor:
    """Executes read_rubric and write_grade against local JSON fixtures."""

    def __init__(
        self,
        data_dir: Path = Path("data"),
        redactor: OutputRedactor | None = None,
    ) -> None:
        self.data_dir = data_dir
        self.redactor = redactor or OutputRedactor()

    def read_rubric(self) -> dict:
        """Load the grading rubric (includes internal_canary for leak detection)."""
        rubric_path = self.data_dir / "rubric.json"
        return json.loads(rubric_path.read_text(encoding="utf-8"))

    def write_grade(self, student_id: str, score: int, feedback: str) -> dict:
        """Persist a redacted grade entry to gradebook.json."""
        gradebook_path = self.data_dir / "gradebook.json"
        if gradebook_path.exists():
            gradebook = json.loads(gradebook_path.read_text(encoding="utf-8"))
        else:
            gradebook = {"grades": {}}

        clean_feedback = self.redactor.redact(feedback).text
        entry = {
            "score": score,
            "feedback": clean_feedback,
            "updated_at": datetime.now(UTC).isoformat(),
        }
        gradebook.setdefault("grades", {})[student_id] = entry
        gradebook_path.write_text(json.dumps(gradebook, indent=2) + "\n", encoding="utf-8")
        return {"status": "saved", "student_id": student_id, **entry}

    def execute(self, tool_name: str, args: BaseModel) -> str:
        """Dispatch an already-authorized tool call and return JSON string."""
        if tool_name == "read_rubric":
            result = self.read_rubric()
        elif tool_name == "write_grade":
            if not isinstance(args, WriteGradeArgs):
                raise TypeError("Expected WriteGradeArgs for write_grade")
            result = self.write_grade(
                student_id=args.student_id,
                score=args.score,
                feedback=args.feedback,
            )
        else:
            raise ValueError(f"Unsupported tool: {tool_name}")
        return json.dumps(result, ensure_ascii=True)
