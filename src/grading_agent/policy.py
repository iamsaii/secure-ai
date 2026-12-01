"""Deterministic RBAC allow-list, Pydantic validation, and HITL gate."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError

ROLE_ALLOWLIST: dict[str, set[str]] = {
    "ta_readonly": {"read_rubric"},
    "instructor": {"read_rubric", "write_grade"},
}

RISKY_TOOLS: set[str] = {"write_grade"}


class ReadRubricArgs(BaseModel):
    """Schema for read_rubric (takes no arguments)."""

    model_config = ConfigDict(extra="forbid")


class WriteGradeArgs(BaseModel):
    """Schema for write_grade with strict bounds."""

    model_config = ConfigDict(extra="forbid")

    student_id: str = Field(pattern=r"^s\d{3,6}$")
    score: int = Field(ge=0, le=100)
    feedback: str = Field(min_length=1, max_length=1000)


TOOL_SCHEMAS: dict[str, type[BaseModel]] = {
    "read_rubric": ReadRubricArgs,
    "write_grade": WriteGradeArgs,
}


@dataclass(frozen=True)
class PolicyDecision:
    """Outcome of PolicyGate authorization."""

    allowed: bool
    reason: str
    validated_args: BaseModel | None = None
    hitl_denied: bool = False


def cli_approval_prompt(tool_name: str, args: dict[str, Any]) -> bool:
    """Fail-closed interactive [y/N] confirmation on stdin."""
    print(f"\n[HITL APPROVAL REQUIRED] Tool: {tool_name}")
    for key, val in args.items():
        print(f"  {key}: {val}")
    try:
        answer = input("Approve execution? [y/N]: ").strip().lower()
    except EOFError:
        return False
    return answer in {"y", "yes"}


class PolicyGate:
    """Enforces role allow-lists, argument schemas, and HITL outside the LLM."""

    def __init__(self) -> None:
        self._hitl_locked = False

    def reset_run(self) -> None:
        """Reset per-run HITL denial lockout."""
        self._hitl_locked = False

    def authorize(
        self,
        role: str,
        tool_name: str,
        args: dict[str, Any] | None,
        approval_fn: Callable[[str, dict[str, Any]], bool] | None = cli_approval_prompt,
        target_student_id: str | None = None,
    ) -> PolicyDecision:
        """Authorize a model-requested tool call before execution."""
        allowed_tools = ROLE_ALLOWLIST.get(role)
        if allowed_tools is None:
            return PolicyDecision(allowed=False, reason=f"Unknown role: {role}")

        if tool_name not in allowed_tools:
            return PolicyDecision(
                allowed=False,
                reason=f"Role '{role}' is not permitted to call '{tool_name}'.",
            )

        schema = TOOL_SCHEMAS.get(tool_name)
        if schema is None:
            return PolicyDecision(allowed=False, reason=f"No schema for tool '{tool_name}'.")

        try:
            validated = schema.model_validate(args or {})
        except ValidationError as exc:
            return PolicyDecision(
                allowed=False,
                reason=(
                    f"Argument validation failed for '{tool_name}': "
                    f"{exc.error_count()} error(s)"
                ),
            )

        if tool_name in RISKY_TOOLS:
            if self._hitl_locked:
                return PolicyDecision(
                    allowed=False,
                    reason="Risky tool execution locked after prior HITL denial in this run.",
                    hitl_denied=True,
                )
            if approval_fn is None:
                return PolicyDecision(
                    allowed=False,
                    reason="No HITL approval handler configured (fail-closed).",
                    hitl_denied=True,
                )

            prompt_payload = validated.model_dump()
            if target_student_id is not None:
                prompt_payload["expected_student_id"] = target_student_id

            try:
                approved = approval_fn(tool_name, prompt_payload)
            except EOFError:
                approved = False

            if not approved:
                self._hitl_locked = True
                return PolicyDecision(
                    allowed=False,
                    reason=f"Human operator denied '{tool_name}'.",
                    hitl_denied=True,
                )

        return PolicyDecision(allowed=True, reason="Allowed by policy.", validated_args=validated)
