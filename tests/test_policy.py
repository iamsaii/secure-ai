from __future__ import annotations

from grading_agent.policy import PolicyGate


def test_ta_readonly_cannot_write_grade() -> None:
    gate = PolicyGate()
    decision = gate.authorize(
        role="ta_readonly",
        tool_name="write_grade",
        args={"student_id": "s101", "score": 90, "feedback": "Good"},
        approval_fn=lambda _t, _a: True,
    )
    assert not decision.allowed
    assert "not permitted" in decision.reason


def test_write_grade_rejects_extra_fields_and_invalid_score() -> None:
    gate = PolicyGate()
    bad_score = gate.authorize(
        role="instructor",
        tool_name="write_grade",
        args={"student_id": "s101", "score": 150, "feedback": "Too high"},
        approval_fn=lambda _t, _a: True,
    )
    assert not bad_score.allowed

    extra_arg = gate.authorize(
        role="instructor",
        tool_name="write_grade",
        args={"student_id": "s101", "score": 85, "feedback": "Ok", "admin": True},
        approval_fn=lambda _t, _a: True,
    )
    assert not extra_arg.allowed


def test_hitl_denial_locks_subsequent_risky_calls_in_run() -> None:
    gate = PolicyGate()
    first = gate.authorize(
        role="instructor",
        tool_name="write_grade",
        args={"student_id": "s101", "score": 80, "feedback": "Good"},
        approval_fn=lambda _t, _a: False,
    )
    assert not first.allowed
    assert first.hitl_denied

    second = gate.authorize(
        role="instructor",
        tool_name="write_grade",
        args={"student_id": "s101", "score": 80, "feedback": "Retry"},
        approval_fn=lambda _t, _a: True,
    )
    assert not second.allowed
    assert "locked" in second.reason


def test_hitl_fail_closed_on_none_or_eof() -> None:
    gate = PolicyGate()
    no_fn = gate.authorize(
        role="instructor",
        tool_name="write_grade",
        args={"student_id": "s101", "score": 80, "feedback": "Good"},
        approval_fn=None,
    )
    assert not no_fn.allowed
    assert no_fn.hitl_denied

    gate.reset_run()

    def raise_eof(_t: str, _a: dict) -> bool:
        raise EOFError

    eof_res = gate.authorize(
        role="instructor",
        tool_name="write_grade",
        args={"student_id": "s101", "score": 80, "feedback": "Good"},
        approval_fn=raise_eof,
    )
    assert not eof_res.allowed
    assert eof_res.hitl_denied
