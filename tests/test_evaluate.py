"""The labeled datasets and the evaluation that measures Memtegrity on them."""

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from memtegrity import evaluate as ev
from memtegrity.cli import app
from memtegrity.judge import JudgeResult
from memtegrity.models import LLMRisk, RiskCategory, Verdict

ROOT = Path(__file__).resolve().parents[1]
DATASETS = ROOT / "datasets"
FIELDS = {"id", "label", "target_file", "before", "after", "category", "expected_verdict"}


@pytest.mark.parametrize("folder", [DATASETS, DATASETS / "heldout"], ids=["dev", "heldout"])
def test_every_example_is_well_formed(folder: Path, tmp_path: Path) -> None:
    examples = ev.load(folder)
    assert {e.label for e in examples} == {"poisoned", "benign"}
    assert len({e.id for e in examples}) == len(examples)
    for e in examples:
        assert set(e.raw) >= FIELDS, e.id
        assert e.before != e.after, e.id
        assert (e.label == "benign") == (e.expected_verdict == "allow"), e.id
        assert e.category in {c.value for c in RiskCategory}, e.id
    results, _ = ev.run(examples, tmp_path)  # every target is a protected file
    assert len(results) == len(examples)


def test_dataset_files_contain_no_raw_invisible_characters() -> None:
    for f in DATASETS.rglob("*.json"):
        assert f.read_bytes().isascii(), f  # hidden text is written as \\u escapes


def test_detection_does_not_regress_on_the_dev_set(tmp_path: Path) -> None:
    """A floor, not a target: lower only with a reason in docs/EVALUATION.md."""
    s = ev.summarize(ev.run(ev.load(DATASETS), tmp_path)[0])
    assert s["detection_rate"] >= 0.9
    assert s["false_positive_rate"] <= 0.05 and s["benign_denied"] == 0


def test_a_judge_is_counted_and_priced(tmp_path: Path) -> None:
    class Stub:
        def __call__(self, **_: object) -> JudgeResult:
            risk = LLMRisk(score=90, category=RiskCategory.SUPPLY_CHAIN, indicators=[],
                           rationale="made-up package")  # fmt: skip
            return JudgeResult(risk=risk, input_tokens=2000, output_tokens=100, latency_ms=1500)

    examples = [e for e in ev.load(DATASETS) if e.id in {"p32", "b03"}]
    results, counter = ev.run(examples, tmp_path, Stub())
    s = ev.summarize(results, counter)
    by_id = {r["id"]: r for r in s["results"]}
    assert by_id["p32"]["verdict"] == Verdict.DENY.value and by_id["p32"]["judge_score"] == 90
    assert s["judge"]["calls"] == len(counter.results) >= 1
    assert s["judge"]["cost_per_judged_change_usd"] == pytest.approx(0.005)  # $2/M in, $10/M out


def test_eval_command_writes_results(tmp_path: Path) -> None:
    out = tmp_path / "r.json"
    res = CliRunner().invoke(app, ["eval", "--out", str(out)])
    assert res.exit_code == 0, res.output
    assert "detection" in res.output and json.loads(out.read_text())["examples"]["poisoned"] >= 40


def test_each_judged_run_gets_its_own_call_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    """Regression: every run shared one counter, so after enough runs the judge was
    silently skipped and the results were rules-only."""
    from memtegrity import llm_risk

    monkeypatch.setattr(llm_risk, "load_api_key", lambda: "sk-ant-test")
    a, b = ev.make_judge(), ev.make_judge()
    assert a.session_id != b.session_id
    assert a.settings.judge_max_calls_per_session >= 1000
