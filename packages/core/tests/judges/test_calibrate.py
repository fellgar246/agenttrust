"""Calibration runs: agreement, sample size, unanswered examples and the cache."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

import pytest

from agenttrust_core.config import LoadOptions, load_project_or_raise
from agenttrust_core.config.project import LoadedProject
from agenttrust_core.harness.ports import TrialRef
from agenttrust_core.judges import Judges
from agenttrust_core.judges.calibrate import (
    MIN_EXAMPLES,
    MIN_KAPPA,
    CalibrationRun,
    run_calibration,
)
from agenttrust_core.models.domain import CachedJudgment
from agenttrust_core.models.llm import ModelRequest
from agenttrust_core.redaction import REDACTED, Redactor
from agenttrust_core.testing.fakes import FakeModelProvider

RUBRIC = "rubrics/quality.yaml"
SECRET = "super-secret-value-xyz"  # noqa: S105 - a test value, not a known key format

_MANIFEST = """\
version: 1
project: demo
agent:
  name: assistant
  entrypoint: app.main:run
  model:
    provider: fake
    name: agent-model
judges:
  default:
    provider: fake
    name: judge-model
"""

_RUBRIC = """\
version: 1
rubric: quality
sees: [output]
criteria:
  - id: answers
    question: Does the reply answer?
"""


class _Cache:
    def __init__(self) -> None:
        self.entries: dict[str, CachedJudgment] = {}

    def get_cached_judgment(self, key: str) -> CachedJudgment | None:
        return self.entries.get(key)

    def put_cached_judgment(self, key: str, judgment: CachedJudgment) -> None:
        self.entries.setdefault(key, judgment)


def _reply(met: bool) -> str:
    return json.dumps({"criteria": [{"id": "answers", "met": met, "rationale": "ok"}]})


def _matching(request: ModelRequest) -> str:
    return _reply('"text": "yes"' in request.messages[-1].content)


def _always_pass(_request: ModelRequest) -> str:
    return _reply(True)


def _labels(texts: list[tuple[str, bool]]) -> str:
    lines = [
        "version: 1",
        f"rubric: {RUBRIC}",
        "threshold: 1",
        "examples:",
    ]
    for index, (text, passed) in enumerate(texts):
        lines.extend(
            [
                f"  - id: ex-{index}",
                f"    passed: {str(passed).lower()}",
                "    trial:",
                "      output:",
                "        outcome: completed",
                f'        text: "{text}"',
            ]
        )
    return "\n".join(lines) + "\n"


def _project(tmp_path: Path, labels: str) -> LoadedProject:
    root = tmp_path / "project"
    (root / "rubrics").mkdir(parents=True)
    (root / "calibrations" / "rubrics" / "quality").mkdir(parents=True)
    (root / "agenttrust.yaml").write_text(_MANIFEST, encoding="utf-8")
    (root / "rubrics" / "quality.yaml").write_text(_RUBRIC, encoding="utf-8")
    (root / "calibrations" / "rubrics" / "quality" / "labels.yaml").write_text(
        labels, encoding="utf-8"
    )
    return load_project_or_raise(root, LoadOptions(environ={}, dotenv=False))


def _run(
    tmp_path: Path,
    texts: list[tuple[str, bool]],
    answer: Callable[[ModelRequest], str],
    *,
    cache: _Cache | None = None,
    redactor: Redactor | None = None,
) -> tuple[CalibrationRun, FakeModelProvider]:
    project = _project(tmp_path, _labels(texts))
    provider = FakeModelProvider(answer)
    judges = Judges(project, mode="live", providers={"fake": provider}, cache=cache)
    labels = next(iter(project.calibrations.values())).model
    result = run_calibration(judges, project, RUBRIC, labels, judge="default", redactor=redactor)
    return result, provider


def test_a_judge_that_always_passes_is_not_calibrated_at_ninety_percent(tmp_path: Path) -> None:
    texts = [("yes", True)] * 90 + [("no", False)] * 10
    result, _provider = _run(tmp_path, texts, _always_pass)
    record = result.record
    assert record.kappa == 0
    assert record.state == "uncalibrated"
    assert record.reason == "low_agreement"
    assert record.examples == 100
    assert result.accuracy == pytest.approx(0.9)
    assert record.ci_low is not None
    assert record.ci_high is not None
    assert -1 <= record.ci_low <= record.kappa <= record.ci_high <= 1
    assert record.judge == "default"
    assert record.judge_model == "judge-model"
    assert record.rubric_hash is not None
    assert record.dataset_hash is not None


def test_thirty_examples_are_not_enough(tmp_path: Path) -> None:
    texts = [("yes", True)] * 20 + [("no", False)] * 10
    result, _provider = _run(tmp_path, texts, _matching)
    record = result.record
    assert record.examples == 30
    assert record.kappa == 1
    assert record.state == "uncalibrated"
    assert record.reason == "insufficient_labels"
    assert record.examples < MIN_EXAMPLES


def test_constant_agreement_is_undefined_once_there_are_enough_examples(tmp_path: Path) -> None:
    result, _provider = _run(tmp_path, [("yes", True)] * 100, _always_pass)
    record = result.record
    assert record.kappa is None
    assert record.ci_low is None
    assert record.state == "uncalibrated"
    assert record.reason == "undefined_kappa"
    assert result.accuracy == 1


def test_a_small_constant_sample_is_still_short_of_labels(tmp_path: Path) -> None:
    result, _provider = _run(tmp_path, [("yes", True)] * 30, _always_pass)
    assert result.record.reason == "insufficient_labels"
    assert result.record.kappa is None


def test_perfect_agreement_on_both_verdicts_is_calibrated(tmp_path: Path) -> None:
    texts = [("yes", True)] * 50 + [("no", False)] * 50
    result, _provider = _run(tmp_path, texts, _matching)
    record = result.record
    assert record.kappa == 1
    assert record.state == "calibrated"
    assert record.reason is None
    assert record.kappa >= MIN_KAPPA
    assert result.accuracy == 1


def test_systematic_disagreement_is_stored_below_zero(tmp_path: Path) -> None:
    texts = [("yes", False), ("yes", False), ("no", True), ("no", True)]
    result, _provider = _run(tmp_path, texts, _matching)
    record = result.record
    assert record.kappa == -1
    assert record.state == "uncalibrated"
    assert record.reason == "insufficient_labels"
    assert record.ci_low is not None
    assert -1 <= record.ci_low <= record.kappa


def test_an_example_with_no_answer_is_left_out(tmp_path: Path) -> None:
    texts = [("yes", True), ("bad", False)]

    def answer(request: ModelRequest) -> str:
        # The retry asks again without repeating the trial as the last message.
        shown = " ".join(message.content for message in request.messages)
        if '"text": "bad"' in shown:
            return "nope"
        return _reply(True)

    result, _provider = _run(tmp_path, texts, answer)
    record = result.record
    assert record.examples == 1
    assert result.unanswered == (
        ("ex-1", "judge 'default' gave no usable answer twice: it is not a JSON object"),
    )
    assert result.accuracy == 1


def test_a_dataset_the_judge_never_answers_has_no_accuracy(tmp_path: Path) -> None:
    result, _provider = _run(tmp_path, [("bad", True), ("bad", False)], lambda _request: "nope")
    record = result.record
    assert record.examples == 0
    assert record.kappa is None
    assert record.reason == "insufficient_labels"
    assert result.accuracy is None
    assert len(result.unanswered) == 2


def test_a_second_run_reuses_the_cached_answer(tmp_path: Path) -> None:
    project = _project(tmp_path, _labels([("yes", True), ("no", False)]))
    provider = FakeModelProvider(_matching)
    cache = _Cache()
    judges = Judges(project, mode="live", providers={"fake": provider}, cache=cache)
    labels = next(iter(project.calibrations.values())).model
    run_calibration(judges, project, RUBRIC, labels, judge="default")
    calls = len(provider.requests)
    run_calibration(judges, project, RUBRIC, labels, judge="default")
    assert calls == 2
    assert len(provider.requests) == calls


def test_the_judge_is_shown_the_redacted_trial(tmp_path: Path) -> None:
    result, provider = _run(
        tmp_path,
        [(f"token {SECRET}", True)],
        _always_pass,
        redactor=Redactor([SECRET]),
    )
    assert SECRET not in provider.requests[0].messages[-1].content
    assert REDACTED in provider.requests[0].messages[-1].content
    assert result.record.examples == 1


def test_an_unlabeled_example_is_not_sent_to_the_judge(tmp_path: Path) -> None:
    labeled = _labels([("yes", True)])
    extra = "\n".join(
        [
            "  - id: later",
            "    passed: null",
            "    trial:",
            "      output:",
            "        outcome: completed",
            '        text: "later"',
            "  - id: ex-0",
        ]
    )
    project = _project(tmp_path, labeled.replace("  - id: ex-0", extra, 1))
    provider = FakeModelProvider(_always_pass)
    judges = Judges(project, mode="live", providers={"fake": provider})
    labels = next(iter(project.calibrations.values())).model
    result = run_calibration(judges, project, RUBRIC, labels, judge="default")
    assert result.unlabeled == ("later",)
    assert result.record.examples == 1
    assert len(provider.requests) == 1


@pytest.mark.parametrize(
    ("name", "rubric", "reason"),
    [
        ("missing", RUBRIC, "judge 'missing' is not in the project"),
        ("default", "rubrics/missing.yaml", "rubric 'rubrics/missing.yaml' is not in the project"),
    ],
)
def test_score_shown_reports_a_missing_judge_or_rubric(
    tmp_path: Path, name: str, rubric: str, reason: str
) -> None:
    project = _project(tmp_path, _labels([("yes", True)]))
    judges = Judges(project, mode="live", providers={"fake": FakeModelProvider(_always_pass)})
    verdict = judges.score_shown(
        name,
        rubric,
        {"output": {"outcome": "completed", "text": "yes"}},
        threshold=1,
        ref=TrialRef(
            run_id="calibration",
            trial_id="ex-0",
            suite="calibration/rubrics/quality",
            case_id="ex-0",
            attempt=1,
        ),
    )
    assert verdict.passed is None
    assert verdict.reason == reason
