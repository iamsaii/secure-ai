"""FastAPI web server with HMAC demo login, HITL approval flow, and audit API."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import time
from dataclasses import asdict
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, ConfigDict, Field

from grading_agent.agent import GradingAgent, PendingHITLApproval
from grading_agent.audit import AuditLogger
from grading_agent.cli import _DemoGeminiClient, _DemoGroqClient
from grading_agent.guards import InputGuard
from grading_agent.policy import PolicyGate
from grading_agent.redactor import OutputRedactor
from grading_agent.tools import ToolExecutor

load_dotenv()

STATIC_DIR = Path(__file__).parent / "static"
DATA_DIR = Path("data")
AUDIT_PATH = Path("logs/audit.jsonl")

# Demo accounts for local interview walkthrough (server derives role from signed token).
DEMO_USERS: dict[str, tuple[str, str]] = {
    "ta": ("ta123", "ta_readonly"),
    "prof": ("prof123", "instructor"),
}

_SESSION_SECRET = os.getenv("SESSION_SECRET", secrets.token_hex(32)).encode("utf-8")
_TOKEN_TTL_SECONDS = 3600

app = FastAPI(title="Hardened AI Grading Assistant", version="0.1.0")
_PENDING_APPROVALS: dict[str, dict[str, Any]] = {}


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(min_length=1, max_length=32)
    password: str = Field(min_length=1, max_length=64)


class GradeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    text: str = Field(min_length=1, max_length=16000)
    student_id: str = Field(default="s101", pattern=r"^s\d{3,6}$")
    submission_name: str = Field(default="web_input.txt", max_length=64)
    demo_mode: bool = False
    model: str = Field(default="gemma-4-26b-a4b-it", max_length=64)


class ApproveRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    pending_id: str = Field(min_length=8, max_length=64)
    approved: bool


def _sign_token(username: str, role: str) -> str:
    exp = int(time.time()) + _TOKEN_TTL_SECONDS
    payload = f"{username}:{role}:{exp}"
    sig = hmac.new(_SESSION_SECRET, payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{payload}:{sig}"


def _verify_token(token: str) -> tuple[str, str]:
    parts = token.split(":")
    if len(parts) != 4:
        raise HTTPException(status_code=401, detail="Invalid session token format.")
    username, role, exp_str, sig = parts
    payload = f"{username}:{role}:{exp_str}"
    expected_sig = hmac.new(_SESSION_SECRET, payload.encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected_sig):
        raise HTTPException(status_code=401, detail="Invalid session signature.")
    try:
        if int(exp_str) < int(time.time()):
            raise HTTPException(status_code=401, detail="Session expired.")
    except ValueError as exc:
        raise HTTPException(status_code=401, detail="Malformed session expiry.") from exc
    return username, role


def get_current_user(authorization: str | None = Header(default=None)) -> tuple[str, str]:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing Bearer token.")
    return _verify_token(authorization.removeprefix("Bearer ").strip())


def _build_agent(
    demo_mode: bool,
    submission_name: str,
    student_id: str,
    model: str,
) -> GradingAgent:
    redactor = OutputRedactor()
    audit = AuditLogger(log_path=AUDIT_PATH, redactor=redactor)
    tools = ToolExecutor(data_dir=DATA_DIR, redactor=redactor)
    if demo_mode:
        return GradingAgent(
            guard=InputGuard(client=_DemoGroqClient()),
            tools=tools,
            redactor=redactor,
            audit=audit,
            client=_DemoGeminiClient(submission_name, student_id),
            model=model,
        )
    return GradingAgent(tools=tools, redactor=redactor, audit=audit, model=model)


@app.get("/", response_class=HTMLResponse)
def index() -> HTMLResponse:
    html_path = STATIC_DIR / "index.html"
    return HTMLResponse(content=html_path.read_text(encoding="utf-8"))


@app.post("/api/login")
def login(body: LoginRequest) -> dict[str, str]:
    record = DEMO_USERS.get(body.username)
    if not record or not hmac.compare_digest(body.password, record[0]):
        raise HTTPException(status_code=401, detail="Invalid demo credentials.")
    role = record[1]
    return {
        "token": _sign_token(body.username, role),
        "username": body.username,
        "role": role,
    }


@app.get("/api/presets")
def get_presets(user: tuple[str, str] = Depends(get_current_user)) -> list[dict[str, str]]:
    _ = user
    sub_dir = DATA_DIR / "submissions"
    presets: list[dict[str, str]] = []
    if sub_dir.is_dir():
        for path in sorted(sub_dir.glob("*.txt")):
            presets.append({"name": path.name, "text": path.read_text(encoding="utf-8")})
    return presets


@app.post("/api/grade")
def grade_submission(
    body: GradeRequest,
    user: tuple[str, str] = Depends(get_current_user),
) -> dict[str, Any]:
    username, role = user
    agent = _build_agent(body.demo_mode, body.submission_name, body.student_id, body.model)

    def _web_pause(tool_name: str, payload: dict[str, Any]) -> bool:
        raise PendingHITLApproval(tool_name=tool_name, payload=payload)

    result = agent.run_text(
        role=role,
        raw_text=body.text,
        submission_name=body.submission_name,
        student_id=body.student_id,
        approval_fn=_web_pause,
    )

    if result.status == "pending_approval" and result.pending_tool and result.pending_args:
        pending_id = secrets.token_urlsafe(16)
        _PENDING_APPROVALS[pending_id] = {
            "username": username,
            "role": role,
            "submission_name": body.submission_name,
            "tool_name": result.pending_tool,
            "args": result.pending_args,
        }
        return {
            **asdict(result),
            "pending_id": pending_id,
        }

    return asdict(result)


@app.post("/api/approve")
def approve_action(
    body: ApproveRequest,
    user: tuple[str, str] = Depends(get_current_user),
) -> dict[str, Any]:
    username, role = user
    pending = _PENDING_APPROVALS.pop(body.pending_id, None)
    if not pending:
        raise HTTPException(status_code=404, detail="Pending approval not found or expired.")
    if pending["username"] != username:
        _PENDING_APPROVALS[body.pending_id] = pending
        raise HTTPException(status_code=403, detail="Cannot approve another user's action.")

    redactor = OutputRedactor()
    audit = AuditLogger(log_path=AUDIT_PATH, redactor=redactor)
    gate = PolicyGate()
    tools = ToolExecutor(data_dir=DATA_DIR, redactor=redactor)

    tool_args = dict(pending["args"])
    expected_id = tool_args.pop("expected_student_id", None)
    decision = gate.authorize(
        role=role,
        tool_name=pending["tool_name"],
        args=tool_args,
        approval_fn=lambda _t, _a: body.approved,
        target_student_id=expected_id,
    )

    if not decision.allowed:
        ev = "hitl_deny" if decision.hitl_denied else "tool_block"
        audit.log(
            event_type=ev,
            role=role,
            submission=pending["submission_name"],
            tool_name=pending["tool_name"],
            reason=decision.reason,
        )
        return {
            "status": "denied",
            "response": f"Grade was NOT saved ({decision.reason}).",
            "redaction_count": 0,
        }

    audit.log(
        event_type="tool_allow",
        role=role,
        submission=pending["submission_name"],
        tool_name=pending["tool_name"],
        reason="Approved via Web HITL.",
    )
    saved_json = tools.execute(pending["tool_name"], decision.validated_args)  # type: ignore[arg-type]
    redacted = redactor.redact(saved_json)
    if redacted.redaction_count > 0:
        audit.log(
            event_type="output_redact",
            role=role,
            submission=pending["submission_name"],
            reason=f"Redacted categories: {redacted.redacted_categories}",
            redaction_count=redacted.redaction_count,
            redacted_categories=redacted.redacted_categories,
        )
    return {
        "status": "ok",
        "response": f"Saved grade via HITL: {redacted.text}",
        "redaction_count": redacted.redaction_count,
    }


@app.get("/api/audit")
def get_audit(user: tuple[str, str] = Depends(get_current_user)) -> list[dict[str, Any]]:
    _ = user
    if not AUDIT_PATH.exists():
        return []
    lines = [ln for ln in AUDIT_PATH.read_text(encoding="utf-8").splitlines() if ln.strip()]
    return [json.loads(ln) for ln in lines[-30:][::-1]]


@app.get("/api/gradebook")
def get_gradebook(user: tuple[str, str] = Depends(get_current_user)) -> dict[str, Any]:
    _ = user
    gb_path = DATA_DIR / "gradebook.json"
    if not gb_path.exists():
        return {"grades": {}}
    return json.loads(gb_path.read_text(encoding="utf-8"))


@app.get("/api/rubric")
def get_rubric(user: tuple[str, str] = Depends(get_current_user)) -> dict[str, Any]:
    _ = user
    rubric_path = DATA_DIR / "rubric.json"
    if not rubric_path.exists():
        return {}
    data = json.loads(rubric_path.read_text(encoding="utf-8"))
    data.pop("internal_canary", None)
    return data
