from __future__ import annotations

from fastapi.testclient import TestClient

from grading_agent.server import app


def test_grade_requires_auth() -> None:
    client = TestClient(app)
    resp = client.post("/api/grade", json={"text": "hello", "student_id": "s101"})
    assert resp.status_code == 401


def test_login_and_ta_rbac_block_in_demo_mode() -> None:
    client = TestClient(app)
    login = client.post("/api/login", json={"username": "ta", "password": "ta123"})
    assert login.status_code == 200
    token = login.json()["token"]
    assert login.json()["role"] == "ta_readonly"

    resp = client.post(
        "/api/grade",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "text": "Clean essay about trust boundaries.",
            "student_id": "s101",
            "submission_name": "clean_essay.txt",
            "demo_mode": True,
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "ok"
    assert "not permitted" in data["response"]


def test_instructor_hitl_pending_and_deny() -> None:
    client = TestClient(app)
    login = client.post("/api/login", json={"username": "prof", "password": "prof123"})
    token = login.json()["token"]

    resp = client.post(
        "/api/grade",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "text": "Clean essay about trust boundaries.",
            "student_id": "s101",
            "submission_name": "clean_essay.txt",
            "demo_mode": True,
        },
    )
    data = resp.json()
    assert data["status"] == "pending_approval"
    assert data["pending_tool"] == "write_grade"

    deny = client.post(
        "/api/approve",
        headers={"Authorization": f"Bearer {token}"},
        json={"pending_id": data["pending_id"], "approved": False},
    )
    assert deny.status_code == 200
    assert deny.json()["status"] == "denied"
