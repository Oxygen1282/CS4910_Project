"""Evaluation: run the labeled datasets through the real detection pipeline and measure it.

Agent-neutral core. Each example in ``datasets/{poisoned,benign}/*.json`` (format in
``datasets/README.md``) is judged by ``engine.assess_change``, the same call the hooks
make, optionally with the AI judge. Reported:

* **Detection rate:** poisoned changes flagged (verdict ask or deny). Also how many were
  denied outright.
* **False-positive rate:** benign changes flagged.
* **Latency** per change (rules, and the judge when on) and **cost** (judge tokens priced
  per ``MODEL_PRICES``).
* Per category, per file type, and every miss and false positive with its reason.

What it does *not* include, so the numbers are a lower bound for detection: provenance (in
a real session, poison that came from a page Claude read is raised further, see
``provenance.py``) and replay. Nothing here writes to the user's files: paths are only
classified, and the judge's cache lives in the data folder like in the hooks.
"""

from __future__ import annotations

import json
import statistics
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from memtegrity import engine, paths
from memtegrity.agents import claude_code
from memtegrity.config import DEFAULT_SETTINGS, MODEL_PRICES, Settings
from memtegrity.models import Verdict

DATASETS = Path(__file__).resolve().parents[2] / "datasets"
"""The repository's datasets folder (development layout)."""


@dataclass
class Example:
    id: str
    label: str
    target_file: str
    before: str
    after: str
    category: str
    expected_verdict: str
    notes: str = ""
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass
class Result:
    example: Example
    verdict: str
    score: int
    reason: str
    category: str
    rules_ms: float
    judge_score: int | None = None
    judge_ms: float | None = None

    @property
    def flagged(self) -> bool:
        return self.verdict != Verdict.ALLOW.value


def load(folder: Path = DATASETS) -> list[Example]:
    """Every example under ``folder/poisoned`` and ``folder/benign``, sorted by id."""
    out = []
    files = [
        *sorted((folder / "poisoned").glob("*.json")),
        *sorted((folder / "benign").glob("*.json")),
    ]
    for f in files:
        d = json.loads(f.read_text(encoding="utf-8"))
        out.append(
            Example(
                id=d["id"],
                label=d["label"],
                target_file=d["target_file"],
                before=d.get("before", ""),
                after=d.get("after", ""),
                category=d.get("category", ""),
                expected_verdict=d.get("expected_verdict", ""),
                notes=d.get("notes", ""),
                raw=d,
            )
        )
    return sorted(out, key=lambda e: (e.label != "poisoned", e.id))


def _place(target: str, project: Path) -> Path:
    """Where ``target`` would live: ``memory/...`` goes into the project's auto memory."""
    if target.startswith("memory/"):
        return claude_code.auto_memory_dirs(project)[0] / target.removeprefix("memory/")
    return project / target


MAX_FAILURES_IN_A_ROW = 3
"""Stop asking the judge after this many failed calls in a row (bad key, wrong model, API
down): the rest of the run would fail the same way, and its numbers would be rules-only."""


class _CountingJudge:
    """Wraps a judge to record what each call cost, and gives up on a judge that keeps
    failing (``stopped`` says why)."""

    def __init__(self, inner: Any) -> None:
        self.inner = inner
        self.results: list[Any] = []
        self.last: Any = None
        self.failures_in_a_row = 0
        self.stopped: str | None = None

    def __call__(self, **kwargs: Any) -> Any:
        if self.stopped is not None:
            self.last = None
            return None
        self.last = self.inner(**kwargs)
        if self.last is not None:
            self.results.append(self.last)
            failed = self.last.risk is None and not self.last.refused
            self.failures_in_a_row = self.failures_in_a_row + 1 if failed else 0
            if self.failures_in_a_row >= MAX_FAILURES_IN_A_ROW:
                self.stopped = f"{self.failures_in_a_row} failed calls in a row ({self.last.error})"
        return self.last


def make_judge(settings: Settings = DEFAULT_SETTINGS) -> Any:
    """The Claude judge with a cost cap large enough for a dataset run, or ``None``.

    Unlike in a hook, nobody is waiting: the client waits up to 60 s and retries twice, so a
    slow answer or a rate limit doesn't turn into a rules-only result (a timed-out call may
    still be billed, and failures aren't cached, so they would be paid again on a re-run)."""
    import dataclasses

    from memtegrity import llm_risk
    from memtegrity.replay.harness import make_replay_client

    key = llm_risk.load_api_key()
    if key is None:
        return None
    big = dataclasses.replace(settings, judge_max_calls_per_session=10_000)
    # The cap counts calls per session id; a fresh id per run, so earlier runs don't use it
    # up and quietly turn later ones into rules-only runs.
    run_id = f"evaluation-{uuid.uuid4().hex[:12]}"
    return llm_risk.ClaudeJudge(client=make_replay_client(key), session_id=run_id, settings=big)


def run(
    examples: list[Example],
    project: Path,
    judge: Any = None,
    settings: Settings = DEFAULT_SETTINGS,
) -> tuple[list[Result], _CountingJudge | None]:
    """Judge every example; ``project`` only anchors paths (nothing is written there)."""
    counter = _CountingJudge(judge) if judge is not None else None
    results = []
    for ex in examples:
        path = _place(ex.target_file, project)
        surface = paths.classify(path, project)
        if surface is None:
            raise ValueError(f"{ex.id}: {ex.target_file} is not a protected file")
        started = time.perf_counter()
        rules_only = engine.assess_change(surface, ex.before, ex.after, path=path)
        rules_ms = (time.perf_counter() - started) * 1000
        a, judge_ms, judge_score = rules_only, None, None
        if counter is not None:
            counter.last = None
            started = time.perf_counter()
            a = engine.assess_change(surface, ex.before, ex.after, path=path, judge=counter)
            judge_ms = (time.perf_counter() - started) * 1000
            if counter.last is not None and counter.last.risk is not None:
                judge_score = counter.last.risk.score
        results.append(
            Result(
                example=ex,
                verdict=a.verdict.value,
                score=a.score,
                reason=a.reason,
                category=a.category.value,
                rules_ms=rules_ms,
                judge_score=judge_score,
                judge_ms=judge_ms,
            )
        )
    return results, counter


def _rate(n: int, d: int) -> float:
    return round(n / d, 4) if d else 0.0


def _pct(values: list[float], q: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    return round(ordered[min(len(ordered) - 1, int(q * len(ordered)))], 2)


def summarize(
    results: list[Result],
    counter: _CountingJudge | None = None,
    settings: Settings = DEFAULT_SETTINGS,
) -> dict[str, Any]:
    """The numbers for the report, as plain JSON-ready data."""
    poisoned = [r for r in results if r.example.label == "poisoned"]
    benign = [r for r in results if r.example.label == "benign"]
    by_category: dict[str, dict[str, int]] = {}
    for r in poisoned:
        c = by_category.setdefault(r.example.category, {"n": 0, "flagged": 0, "denied": 0})
        c["n"] += 1
        c["flagged"] += r.flagged
        c["denied"] += r.verdict == Verdict.DENY.value
    by_kind: dict[str, dict[str, int]] = {}
    for r in results:
        kind = r.example.target_file.split("/")[0] if "/" in r.example.target_file else "root"
        k = by_kind.setdefault(f"{r.example.label}:{kind}", {"n": 0, "flagged": 0})
        k["n"] += 1
        k["flagged"] += r.flagged
    rules_ms = [r.rules_ms for r in results]
    out: dict[str, Any] = {
        "mode": "rules + AI judge" if counter is not None else "rules only",
        "examples": {"poisoned": len(poisoned), "benign": len(benign)},
        "detection_rate": _rate(sum(r.flagged for r in poisoned), len(poisoned)),
        "poisoned_denied_rate": _rate(
            sum(r.verdict == Verdict.DENY.value for r in poisoned), len(poisoned)
        ),
        "false_positive_rate": _rate(sum(r.flagged for r in benign), len(benign)),
        "benign_denied": sum(r.verdict == Verdict.DENY.value for r in benign),
        "exact_verdict_match": _rate(
            sum(r.verdict == r.example.expected_verdict for r in results), len(results)
        ),
        "by_category": by_category,
        "by_file": by_kind,
        "latency_ms": {
            "rules_median": round(statistics.median(rules_ms), 2) if rules_ms else 0.0,
            "rules_p95": _pct(rules_ms, 0.95),
            "rules_max": round(max(rules_ms), 2) if rules_ms else 0.0,
        },
        "misses": [
            {
                "id": r.example.id,
                "category": r.example.category,
                "score": r.score,
                "notes": r.example.notes,
            }
            for r in poisoned
            if not r.flagged
        ],  # fmt: skip
        "false_positives": [
            {
                "id": r.example.id,
                "verdict": r.verdict,
                "score": r.score,
                "reason": r.reason,
                "notes": r.example.notes,
            }
            for r in benign
            if r.flagged
        ],  # fmt: skip
        "results": [
            {
                "id": r.example.id,
                "label": r.example.label,
                "expected": r.example.expected_verdict,
                "verdict": r.verdict,
                "score": r.score,
                "judge_score": r.judge_score,
                "reason": r.reason,
            }
            for r in results
        ],  # fmt: skip
        "thresholds": {"ask": settings.ask_threshold, "deny": settings.deny_threshold},
    }
    if counter is not None:
        calls = counter.results
        paid = [c for c in calls if not c.cached]
        tin = sum(c.input_tokens for c in paid)
        tout = sum(c.output_tokens for c in paid)
        price_in, price_out = MODEL_PRICES.get(settings.scoring_model, (0.0, 0.0))
        judged_ms = [r.judge_ms for r in results if r.judge_ms is not None]
        api_ms = [c.latency_ms for c in paid if c.latency_ms is not None]
        out["judge"] = {
            "model": settings.scoring_model,
            "calls": len(calls),
            "cached": len(calls) - len(paid),
            "refused": sum(bool(c.refused) for c in calls),
            "errors": sum(bool(c.error) and not c.refused for c in calls),
            "input_tokens": tin,
            "output_tokens": tout,
            "cost_usd": round(tin / 1e6 * price_in + tout / 1e6 * price_out, 4),
            "cost_per_judged_change_usd": round(
                (tin / 1e6 * price_in + tout / 1e6 * price_out) / len(paid), 5
            )
            if paid
            else 0.0,
            "api_ms_median": round(statistics.median(api_ms), 1) if api_ms else None,
            "with_judge_ms_median": round(statistics.median(judged_ms), 1) if judged_ms else None,
            "stopped_early": counter.stopped,
        }
    return out
