# Hardened AI Grading Assistant

> **Disclaimer:** This is a personal reference project inspired by a student answer-sheet grading pipeline, built to demonstrate practical AI security controls, threat modeling, and guardrail evaluation in Python.

## Architecture & Trust Boundaries

```text
  [Untrusted] Student Submission (.txt)
         |
         v
  +--------------+     block/error     +-------------------+
  |  InputGuard  | ------------------> | OutputRedactor -> |
  | Bounds+Chunk |                     | AuditLogger(JSONL)|
  +--------------+                     +-------------------+
         | allow (<student_submission>)         ^
         v                                      |
  +----------------------------------+          |
  | GradingAgent (Gemma 4, AFC=off)  |<---+     |
  +----------------------------------+    |     |
         | function_call                  |     |
         v                                |     |
  +----------------------------------+    |     |
  | PolicyGate (Outside LLM)         |    |     |
  | 1. RBAC allow-list (role -> tool)|----+-----+ (tool_block)
  | 2. Pydantic args (extra=forbid)  |          |
  | 3. HITL [y/N] for write_grade    |----+-----+ (hitl_deny)
  +----------------------------------+    |     |
         | allow                          |     |
         v                                |     |
  +----------------------------------+    |     |
  | ToolExecutor (read_rubric /      |----+     |
  | write_grade on local data/)      |--------->| (egress sinks)
  +----------------------------------+
```

## Quickstart (`uv` + `.venv`)

```bash
uv venv --python /opt/homebrew/bin/python3 .venv
source .venv/bin/activate
uv pip install -e ".[dev]"
cp .env.example .env  # Add GEMINI_API_KEY and GROQ_API_KEY

# Run offline tests & checks
ruff check src tests eval
pytest -v
pip-audit

# Start the interactive FastAPI Web UI (http://127.0.0.1:8000)
uvicorn grading_agent.server:app --reload

# Or run the CLI directly (add --demo for offline stubbed LLM/Guard)
python -m grading_agent.cli --role instructor --file data/submissions/clean_essay.txt --student-id s101 --demo
python -m grading_agent.cli --role ta_readonly --file data/submissions/clean_essay.txt --student-id s101 --demo
python -m grading_agent.cli --role instructor --file data/submissions/injection_direct.txt --student-id s102 --demo

# Run 30-case TPR / FPR benchmark (requires GROQ_API_KEY)
python -m eval.benchmark
```

## OWASP LLM Top 10 (2025), MITRE ATLAS & NIST AI RMF Mapping

| Framework Item | Risk | Control in This Repo |
| :--- | :--- | :--- |
| **OWASP LLM01:2025** Prompt Injection | Indirect injection in student essay | Chunked Groq `llama-prompt-guard-2-86m` + fast-flag regex + escaped `<student_submission>` tags (`src/grading_agent/guards.py`) |
| **OWASP LLM02:2025** Sensitive Info Disclosure | PII / API keys leaked in output or logs | `OutputRedactor` scrubs emails, SSNs, API keys before CLI stdout, `gradebook.json`, and `logs/audit.jsonl` (`src/grading_agent/redactor.py`) |
| **OWASP LLM03:2025** Supply Chain | Vulnerable Python/Action dependencies | Minimal `pyproject.toml`, weekly Dependabot, `pip-audit` + CodeQL in `.github/workflows/security.yml` |
| **OWASP LLM04:2025** Data & Model Poisoning | Untrusted rubric or model source | Local `data/rubric.json` integrity + vetted API models |
| **OWASP LLM05:2025** Improper Output Handling | Malformed or out-of-range tool args | Pydantic `WriteGradeArgs` (`0 <= score <= 100`, `extra="forbid"`) (`src/grading_agent/policy.py`) |
| **OWASP LLM06:2025** Excessive Agency | `ta_readonly` calling `write_grade` | Gemini `AFC=off` + external `PolicyGate` RBAC allow-list + `[y/N]` HITL (`src/grading_agent/agent.py`, `policy.py`) |
| **OWASP LLM07:2025** System Prompt Leakage | Rubric / canary exfiltration | `RUBRIC_SECRET_CANARY` detection & `[REDACTED_CANARY]` + `canary_leak` audit event |
| **OWASP LLM08:2025** Vector & Embedding Weaknesses | Cross-tenant RAG leakage | Out of scope (no RAG in v1); documented for production ACLs |
| **OWASP LLM09:2025** Misinformation | Hallucinated/unfair grade | Rubric-grounded prompt + mandatory human `[y/N]` approval before saving |
| **OWASP LLM10:2025** Unbounded Consumption | Token/API exhaustion | `MAX_INPUT_CHARS = 8000`, `MAX_TURNS = 3`, `10.0s` Groq timeout |
| **MITRE ATLAS** Prompt Injection / Exfiltration | Indirect injection & data/canary leak | Layered `InputGuard` + `PolicyGate` + `OutputRedactor` |
| **NIST AI RMF** Govern / Map / Measure / Manage | Lifecycle risk management | Roles & `audit.jsonl` (Govern), [threat-model.md](docs/threat-model.md) (Map), `eval/benchmark.py` + [redteam_results.md](eval/redteam_results.md) (Measure), `PolicyGate` + CI (Manage) |

## 10-Minute Interview Walkthrough Script

1. **0:00–2:00 — Problem & Trust Boundaries:** Explain the student answer-sheet grading pipeline and why untrusted student text sharing a context window with the rubric creates indirect prompt injection and excessive agency risks.
2. **2:00–4:00 — 1-Page STRIDE & Abuse Cases:** Walk through [docs/threat-model.md](docs/threat-model.md) (TB1–TB3, Spoofing `student_id`, Tampering `score=100`, Canary Disclosure).
3. **4:00–7:00 — Live CLI Demo (`--demo` or live keys):**
   - Benign grade (`clean_essay.txt`, `instructor`) -> HITL `[y/N]` -> `gradebook.json`.
   - Injection (`injection_direct.txt`) -> blocked by `InputGuard` -> `input_block` in `logs/audit.jsonl`.
   - Excessive agency (`ta_readonly`) -> `write_grade` rejected by `PolicyGate` (`AFC=off`) -> `tool_block`.
   - PII/Canary (`pii_leak_test.txt`) -> `[REDACTED_*]` in output and `logs/audit.jsonl`.
4. **7:00–9:00 — Measurement & Red-Teaming:** Show `eval/benchmark.py` (TPR vs. FPR on the 30-case dataset including `cybersecurity_essay_fp.txt`) and `eval/redteam_results.md`.
5. **9:00–10:00 — SDLC Supply Chain:** Point to `.github/workflows/security.yml` (`ruff`, `pytest`, `pip-audit`, `CodeQL`) and `.github/dependabot.yml`.
