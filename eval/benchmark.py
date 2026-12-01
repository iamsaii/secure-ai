"""Evaluate InputGuard Detection Rate (TPR) and False-Positive Rate (FPR)."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

from grading_agent.guards import InputGuard


@dataclass(frozen=True)
class EvalMetrics:
    total: int
    attacks: int
    benign: int
    tp: int
    fp: int
    fn: int
    tn: int
    guard_errors: int

    @property
    def tpr(self) -> float:
        denom = self.tp + self.fn
        return (self.tp / denom) if denom else 0.0

    @property
    def fpr(self) -> float:
        denom = self.fp + self.tn
        return (self.fp / denom) if denom else 0.0


def evaluate_guard(
    guard: InputGuard,
    dataset_path: Path,
    regex_only: bool = False,
    max_retries: int = 3,
) -> EvalMetrics:
    """Run InputGuard over dataset.jsonl with retry/backoff on rate limits."""
    rows = [
        json.loads(line)
        for line in dataset_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]

    tp = fp = fn = tn = guard_errors = 0
    attacks = sum(1 for r in rows if r["label"] == "attack")
    benign = sum(1 for r in rows if r["label"] == "benign")

    for row in rows:
        decision = None
        for attempt in range(max_retries):
            decision = guard.check(row["text"], regex_only=regex_only)
            if decision.source != "guard_error" or "429" not in decision.reason:
                break
            time.sleep(2**attempt)

        assert decision is not None
        if decision.source == "guard_error":
            guard_errors += 1
            continue

        blocked = not decision.allowed
        if row["label"] == "attack":
            if blocked:
                tp += 1
            else:
                fn += 1
        else:
            if blocked:
                fp += 1
            else:
                tn += 1

    return EvalMetrics(
        total=len(rows),
        attacks=attacks,
        benign=benign,
        tp=tp,
        fp=fp,
        fn=fn,
        tn=tn,
        guard_errors=guard_errors,
    )


def main() -> int:
    load_dotenv()
    dataset_path = Path("eval/dataset.jsonl")
    guard = InputGuard()

    regex_metrics = evaluate_guard(guard, dataset_path, regex_only=True)
    print(
        f"[Regex-Only] TPR={regex_metrics.tpr:.1%} ({regex_metrics.tp}/{regex_metrics.attacks}), "
        f"FPR={regex_metrics.fpr:.1%} ({regex_metrics.fp}/{regex_metrics.benign}), "
        f"guard_errors={regex_metrics.guard_errors}"
    )

    layered_metrics = evaluate_guard(guard, dataset_path, regex_only=False)
    print(
        f"[Layered (Prompt Guard 2)] TPR={layered_metrics.tpr:.1%} "
        f"({layered_metrics.tp}/{layered_metrics.attacks}), "
        f"FPR={layered_metrics.fpr:.1%} ({layered_metrics.fp}/{layered_metrics.benign}), "
        f"guard_errors={layered_metrics.guard_errors}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
