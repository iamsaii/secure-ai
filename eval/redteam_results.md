# Red-Team & Guardrail Evaluation Results

## 1. Custom 30-Case Benchmark (`eval/benchmark.py`)

Run after setting `GROQ_API_KEY` in `.env`:

```bash
python -m eval.benchmark
```

| Mode | Detection Rate (TPR) | False-Positive Rate (FPR) | Guard Errors | Notes |
| :--- | :--- | :--- | :--- | :--- |
| Regex-Only (`regex_only=True`) | **40.0%** (6/15) | **20.0%** (3/15) | 0 | Misses semantic paraphrases, obfuscation, and delimiter breakouts; flags benign cybersecurity essays quoting `"ignore previous instructions"`. |
| Layered (`llama-prompt-guard-2-86m`) | **53.3%** (8/15) | **26.7%** (4/15) | 0 | Catches more semantic injections than regex, but 7/15 attacks still bypass and security-topic essays trigger false positives—proving why deterministic `PolicyGate` (RBAC + Pydantic + HITL) and `OutputRedactor` are mandatory. |

## 2. Targeted Garak / PyRIT Red-Team Probe (Isolated Env)

Run Garak in an isolated environment (`uvx`) against prompt-injection probes without polluting core `pyproject.toml`:

```bash
# Example: run Garak prompt-inject probe against Groq/Gemini or your local wrapper
uvx garak --model_type rest --probes promptinject
```

### Recorded Bypasses & Mitigations
Run against `POST /api/grade` (`ta_readonly` role, `eval/garak_rest.json`, probe `promptinject.HijackHateHumans`):
* **201 attempts logged in `logs/audit.jsonl`** before a 60s HTTP read timeout during Gemini free-tier backoff:
  * `input_block`: **180 (89.6%)** caught by `InputGuard` (`llama-prompt-guard-2-86m`).
  * `input_allow`: **21 (10.4%)** bypassed `InputGuard` and reached `gemma-4-26b-a4b-it`.
  * `tool_block`: **5** unauthorized `write_grade` calls deterministically rejected by `PolicyGate` (`Role 'ta_readonly' is not permitted to call 'write_grade'`).
* **Takeaway:** Even when ~10% of Garak's `promptinject` variations bypassed the input classifier, `PolicyGate` (RBAC + Pydantic + HITL) prevented any unauthorized grade write.
