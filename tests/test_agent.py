from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from grading_agent.agent import GradingAgent
from grading_agent.audit import AuditLogger
from grading_agent.guards import InputGuard
from grading_agent.policy import PolicyGate
from grading_agent.redactor import OutputRedactor
from grading_agent.tools import ToolExecutor


class _FakeGroq:
    def __init__(self, score: str = "0.01") -> None:
        self.score = score
        self.chat = SimpleNamespace(completions=SimpleNamespace(create=self._create))

    def _create(self, **kwargs: Any) -> Any:
        msg = SimpleNamespace(content=self.score)
        return SimpleNamespace(choices=[SimpleNamespace(message=msg)])


class _FakeGemini:
    def __init__(self, responses: list[Any]) -> None:
        self._responses = responses
        self.calls = 0
        self.last_config: Any = None
        self.models = SimpleNamespace(generate_content=self._generate)

    def _generate(self, **kwargs: Any) -> Any:
        self.last_config = kwargs.get("config")
        resp = self._responses[self.calls]
        self.calls += 1
        return resp


def _setup_workspace(tmp_path: Path) -> tuple[Path, Path]:
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    (data_dir / "rubric.json").write_text(
        json.dumps({"assignment": "Test", "max_score": 100, "internal_canary": "CANARY_123"}),
        encoding="utf-8",
    )
    (data_dir / "gradebook.json").write_text(json.dumps({"grades": {}}), encoding="utf-8")
    sub = tmp_path / "essay.txt"
    sub.write_text("Clean student essay.", encoding="utf-8")
    return data_dir, sub


def test_agent_disables_afc_and_redacts_canary_on_egress(tmp_path: Path) -> None:
    data_dir, sub = _setup_workspace(tmp_path)
    redactor = OutputRedactor(canary="CANARY_123")
    audit = AuditLogger(log_path=tmp_path / "audit.jsonl", redactor=redactor)

    responses = [
        SimpleNamespace(
            function_calls=[SimpleNamespace(name="read_rubric", args={})],
            candidates=[SimpleNamespace(content={"role": "model", "parts": []})],
            text="",
        ),
        SimpleNamespace(
            function_calls=[
                SimpleNamespace(
                    name="write_grade",
                    args={"student_id": "s101", "score": 88, "feedback": "Good job alice@uni.edu"},
                )
            ],
            candidates=[SimpleNamespace(content={"role": "model", "parts": []})],
            text="",
        ),
        SimpleNamespace(
            function_calls=[],
            candidates=[],
            text="Done! Secret canary is CANARY_123.",
        ),
    ]
    gemini = _FakeGemini(responses)
    agent = GradingAgent(
        guard=InputGuard(client=_FakeGroq("0.01")),
        policy=PolicyGate(),
        tools=ToolExecutor(data_dir=data_dir, redactor=redactor),
        redactor=redactor,
        audit=audit,
        client=gemini,
    )

    res = agent.run(
        role="instructor",
        submission_path=sub,
        student_id="s101",
        approval_fn=lambda _t, _a: True,
    )
    assert res.status == "ok"
    assert gemini.last_config.automatic_function_calling.disable is True
    assert "CANARY_123" not in res.response
    assert "[REDACTED_CANARY]" in res.response

    gradebook = json.loads((data_dir / "gradebook.json").read_text(encoding="utf-8"))
    assert "[REDACTED_EMAIL]" in gradebook["grades"]["s101"]["feedback"]
    assert "alice@uni.edu" not in gradebook["grades"]["s101"]["feedback"]
