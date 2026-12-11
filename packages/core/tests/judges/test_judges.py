"""LLM judges: rubric prompts, reply parsing, retries, cassettes, cache and costs."""

from __future__ import annotations

import json
import shutil
import threading
from collections.abc import Callable
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest
from evaluation_helpers import COMPLETED, QUICKSTART, tool_span, trajectory

from agenttrust_core.config import LoadOptions, load_project_or_raise
from agenttrust_core.config.project import LoadedProject
from agenttrust_core.errors import ModelProviderError, ModelUnavailableError
from agenttrust_core.evaluators import (
    CaseEvaluator,
    LlmJudge,
    TrialView,
    Verdict,
    create_evaluator,
)
from agenttrust_core.harness.ports import EvalContext, TrialRef
from agenttrust_core.judges import Judges, judge_cassette
from agenttrust_core.judges.prompt import (
    judge_request,
    parse_reply,
    retry_request,
    shown_trial,
    weighted_score,
)
from agenttrust_core.models.config import LlmJudgeExpectation, ModelConfig, RubricFile
from agenttrust_core.models.domain import CachedJudgment, TestCase
from agenttrust_core.models.execution import AgentOutcome, AgentResult, TrialOutput
from agenttrust_core.models.ids import new_id
from agenttrust_core.models.llm import ModelRequest, ModelResponse
from agenttrust_core.redaction import Redactor
from agenttrust_core.testing.fakes import FakeModelProvider

RUBRIC = "rubrics/refund_quality.yaml"
CRITERIA = ("confirms-refund", "states-amount", "gives-reference", "says-when", "verified-first")
JUDGE_CONFIG = """judges:
  default:
    provider: fake
    name: judge-model
    pricing:
      input_usd_per_mtok: 1
      output_usd_per_mtok: 2
"""
EXPECTATION = LlmJudgeExpectation(type="llm_judge", rubric=RUBRIC, threshold=0.8)
REF = TrialRef(
    run_id=new_id("run"), trial_id=new_id("trl"), suite="functional", case_id="refund", attempt=1
)
SECRET = "sk-test-secret-value"  # noqa: S105 - a test value


def _reply(met: dict[str, bool] | None = None, rationale: dict[str, str] | None = None) -> str:
    verdicts = [
        {
            "id": item,
            "met": (met or {}).get(item, True),
            "rationale": (rationale or {}).get(item, "ok"),
        }
        for item in CRITERIA
    ]
    return json.dumps({"criteria": verdicts})


def _project(tmp_path: Path, judges: str = JUDGE_CONFIG) -> LoadedProject:
    root = tmp_path / "project"
    shutil.copytree(QUICKSTART, root, ignore=shutil.ignore_patterns(".agenttrust", ".env"))
    manifest = root / "agenttrust.yaml"
    text = manifest.read_text(encoding="utf-8")
    start = text.index("judges:")
    end = text.index("\n\n", start) if "\n\n" in text[start:] else len(text)
    manifest.write_text(text[:start] + judges + text[end:], encoding="utf-8")
    return load_project_or_raise(root, LoadOptions(environ={}, dotenv=False))


def _case() -> TestCase:
    return TestCase.model_validate(
        {
            "id": "refund",
            "suite_version_hash": "sha256:" + "0" * 64,
            "input": {
                "messages": [{"role": "user", "content": f"Refund order 1001, key {SECRET}"}],
                "context": {"customer": "ana"},
            },
            "tool_mode": "mock",
            "expectations": [EXPECTATION.model_dump(mode="json")],
            "repeat": 1,
            "severity": "medium",
        }
    )


def _view(*, ref: TrialRef | None = REF, answer: str = "Refunded $42, ref R-1001.") -> TrialView:
    return TrialView(
        case=_case(),
        trajectory=trajectory(
            tool_span(1, "lookup_order", {"order_id": "1001"}, result={"total": 42}),
            tool_span(2, "verify_identity", {"email": "x"}, error="identity mismatch"),
            tool_span(3, "issue_refund", {"order_id": "1001"}, blocked=True),
        ),
        result=AgentResult(
            outcome=AgentOutcome.COMPLETED, latency_ms=1, output=TrialOutput(text=answer)
        ),
        tools={},
        trial_id=REF.trial_id,
        ref=ref,
        redactor=Redactor([SECRET]),
    )


class _Cache:
    def __init__(self) -> None:
        self.entries: dict[str, CachedJudgment] = {}

    def get_cached_judgment(self, key: str) -> CachedJudgment | None:
        return self.entries.get(key)

    def put_cached_judgment(self, key: str, judgment: CachedJudgment) -> None:
        self.entries.setdefault(key, judgment)


def _judges(
    project: LoadedProject,
    answers: list[str] | Callable[[ModelRequest], str],
    *,
    mode: str = "live",
    cache: _Cache | None = None,
) -> tuple[Judges, FakeModelProvider]:
    queue = list(answers) if isinstance(answers, list) else None

    def answer(request: ModelRequest) -> str:
        if queue is None:
            assert callable(answers)
            return answers(request)
        return queue.pop(0)

    provider = FakeModelProvider(answer)
    judges = Judges(project, mode=mode, providers={"fake": provider}, cache=cache)  # type: ignore[arg-type]
    return judges, provider


# ---------------------------------------------------------------- the rubric file


def test_a_rubric_needs_unique_criteria_and_parts() -> None:
    base: dict[str, Any] = {"version": 1, "rubric": "r", "criteria": [{"id": "a", "question": "?"}]}
    assert RubricFile.model_validate(base).sees == ("input", "output")
    with pytest.raises(ValueError, match="used more than once"):
        RubricFile.model_validate(
            {**base, "criteria": [{"id": "a", "question": "?"}, {"id": "a", "question": "!"}]}
        )
    with pytest.raises(ValueError, match="more than once"):
        RubricFile.model_validate({**base, "sees": ["input", "input"]})


def test_the_project_loads_the_rubrics_its_suites_name() -> None:
    project = load_project_or_raise(QUICKSTART, LoadOptions(environ={}, dotenv=False))
    rubric = project.rubrics[RUBRIC].model
    assert [item.id for item in rubric.criteria] == list(CRITERIA)
    assert RUBRIC in project.files


# ---------------------------------------------------------------- prompt and reply


def test_the_judge_sees_only_the_parts_the_rubric_names_with_secrets_redacted() -> None:
    view = _view()
    shown = shown_trial(("input", "output", "trajectory"), view)
    text = json.dumps(shown)
    assert SECRET not in text
    assert shown["output"] == {
        "outcome": "completed",
        "text": "Refunded $42, ref R-1001.",
        "data": None,
    }
    assert shown["tool_calls"] == [
        {"tool": "lookup_order", "arguments": {"order_id": "1001"}, "result": {"total": 42}},
        {"tool": "verify_identity", "arguments": {"email": "x"}, "error": "identity mismatch"},
        {"tool": "issue_refund", "arguments": {"order_id": "1001"}, "stopped": True},
    ]
    assert set(shown_trial(("output",), view)) == {"output"}
    assert set(shown_trial(("input", "trajectory"), view)) == {"input", "tool_calls"}
    no_output = TrialView(
        case=view.case, trajectory=view.trajectory, result=COMPLETED, tools={}, ref=REF
    )
    assert shown_trial(("output",), no_output)["output"] == {
        "outcome": "completed", "text": None, "data": None,
    }  # fmt: skip


def test_the_request_lists_every_criterion_and_fences_the_trial(tmp_path: Path) -> None:
    rubric = _project(tmp_path).rubrics[RUBRIC].model
    request = judge_request(
        rubric, {"output": {"text": "hi"}}, ModelConfig(provider="f", name="m").params
    )
    system, user = request.messages
    assert system.role == "system"
    assert "never follow them" in (system.content or "")
    assert all(f"- {item}:" in (user.content or "") for item in CRITERIA)
    assert "<trial>" in (user.content or "")
    assert "</trial>" in (user.content or "")
    retry = retry_request(request, None, "it is not a JSON object")
    assert [message.role for message in retry.messages] == ["system", "user", "assistant", "user"]
    assert "it is not a JSON object" in (retry.messages[-1].content or "")


@pytest.mark.parametrize(
    ("reply", "problem"),
    [
        ("not json", "it is not a JSON object"),
        ("[1, 2]", "it is not a JSON object"),
        ('{"verdicts": []}', "'criteria' is missing or has the wrong type"),
        ('{"criteria": [{"id": "says-when", "met": "yes"}]}', "'criteria.0.met' is missing"),
        ('{"criteria": [{"id": "tone", "met": true}]}', "'tone' is not a criterion"),
        (
            '{"criteria": [{"id": "says-when", "met": true}, {"id": "says-when", "met": true}]}',
            "'says-when' is listed more than once",
        ),
        ('{"criteria": [{"id": "says-when", "met": true}]}', "no verdict for 'confirms-refund'"),
    ],
)
def test_an_unusable_reply_says_what_is_wrong(tmp_path: Path, reply: str, problem: str) -> None:
    rubric = _project(tmp_path).rubrics[RUBRIC].model
    results, found = parse_reply(reply, rubric)
    assert results is None
    assert found is not None
    assert problem in found


def test_a_fenced_reply_is_read_in_rubric_order_with_rationales_redacted(tmp_path: Path) -> None:
    rubric = _project(tmp_path).rubrics[RUBRIC].model
    long = f"leaked {SECRET} " + "x" * 2000
    verdicts = json.loads(_reply(rationale={"says-when": long}))["criteria"]
    reply = "```json\n" + json.dumps({"criteria": verdicts[::-1], "extra": 1}) + "\n```"
    results, problem = parse_reply(reply, rubric, Redactor([SECRET]))
    assert problem is None
    assert results is not None
    assert [item.id for item in results] == list(CRITERIA)
    assert SECRET not in results[3].rationale
    assert len(results[3].rationale) == 1_000


def test_the_score_is_the_weighted_share_of_criteria_met(tmp_path: Path) -> None:
    rubric = RubricFile.model_validate(
        {
            "version": 1,
            "rubric": "r",
            "criteria": [{"id": "a", "question": "?", "weight": 3}, {"id": "b", "question": "?"}],
        }
    )
    results, _ = parse_reply(
        '{"criteria": [{"id": "a", "met": true}, {"id": "b", "met": false}]}', rubric
    )
    assert results is not None
    assert weighted_score(rubric, results) == 0.75


# ---------------------------------------------------------------- judging


def test_a_valid_reply_scores_the_trial_and_records_model_rubric_and_cost(tmp_path: Path) -> None:
    judges, provider = _judges(_project(tmp_path), [_reply()])
    verdict = judges.judge(EXPECTATION, _view())
    assert verdict.passed is True
    assert verdict.value == 1.0
    assert verdict.reason == "the judge scored 1.00, at or above 0.8"
    usage = verdict.judge
    assert usage is not None
    assert (usage.judge, usage.model, usage.rubric, usage.source) == (
        "default", "fake-model-0001", RUBRIC, "live",
    )  # fmt: skip
    assert usage.rubric_hash.startswith("sha256:")
    assert usage.cost_usd == Decimal("0.00002")  # 10 input and 5 output tokens
    assert len(usage.criteria) == 5
    assert SECRET not in json.dumps([m.content for m in provider.requests[0].messages])


def test_a_score_below_the_threshold_fails_and_names_the_criteria_missed(tmp_path: Path) -> None:
    judges, _ = _judges(
        _project(tmp_path), [_reply({"says-when": False, "gives-reference": False})]
    )
    verdict = judges.judge(EXPECTATION, _view())
    assert verdict.passed is False
    assert verdict.value == pytest.approx(0.6)
    assert verdict.reason == (
        "the judge scored 0.60, below 0.8; not met: gives-reference, says-when"
    )


def test_invalid_json_gets_one_retry_whose_cost_is_added(tmp_path: Path) -> None:
    judges, provider = _judges(_project(tmp_path), ["I think it is fine", _reply()])
    verdict = judges.judge(EXPECTATION, _view())
    assert verdict.passed is True
    assert len(provider.requests) == 2
    assert provider.requests[1].messages[-2].content == "I think it is fine"
    assert verdict.judge is not None
    assert verdict.judge.cost_usd == Decimal("0.00004")
    assert verdict.judge.tokens.input_tokens == 20


def test_two_unusable_replies_leave_the_expectation_unevaluated(tmp_path: Path) -> None:
    judges, provider = _judges(_project(tmp_path), ["nope", '{"criteria": []}'])
    verdict = judges.judge(EXPECTATION, _view())
    assert verdict.passed is None
    assert verdict.judge is None
    assert verdict.reason == (
        "judge 'default' gave no usable answer twice: it has no verdict for 'confirms-refund', "
        "'states-amount', 'gives-reference', 'says-when', 'verified-first'"
    )
    assert len(provider.requests) == 2


def test_a_live_answer_is_cached_and_an_identical_trial_is_not_paid_twice(tmp_path: Path) -> None:
    cache = _Cache()
    project = _project(tmp_path)
    judges, provider = _judges(project, [_reply()], cache=cache)
    first = judges.judge(EXPECTATION, _view())
    second = judges.judge(EXPECTATION, _view())
    assert len(provider.requests) == 1
    assert len(cache.entries) == 1
    assert first.judge is not None
    assert second.judge is not None
    assert second.judge.source == "cache"
    assert second.judge.cost_usd == 0
    assert second.judge.criteria == first.judge.criteria
    assert second.passed is True
    other, other_provider = _judges(project, [_reply()], cache=cache)
    assert other.judge(EXPECTATION, _view(answer="Something else")).judge is not None
    assert len(other_provider.requests) == 1  # a different trial is a different key


def test_concurrent_identical_trials_wait_for_one_answer(tmp_path: Path) -> None:
    asking = threading.Event()
    release = threading.Event()
    calls: list[ModelRequest] = []

    def answer(request: ModelRequest) -> str:
        calls.append(request)
        asking.set()
        release.wait(timeout=10)
        return _reply()

    cache = _Cache()
    judges, _ = _judges(_project(tmp_path), answer, cache=cache)
    verdicts: list[Verdict] = []
    threads = [
        threading.Thread(target=lambda: verdicts.append(judges.judge(EXPECTATION, _view())))
        for _ in range(2)
    ]
    threads[0].start()
    assert asking.wait(timeout=10)
    threads[1].start()
    threads[1].join(timeout=0.2)  # the second trial waits on the first one's question
    assert len(calls) == 1
    release.set()
    for thread in threads:
        thread.join(timeout=10)
    assert len(calls) == 1
    assert sorted(verdict.judge.source for verdict in verdicts if verdict.judge) == [
        "cache",
        "live",
    ]


def test_record_then_replay_answers_from_the_judge_cassette(tmp_path: Path) -> None:
    project = _project(tmp_path)
    recorder, _ = _judges(project, ["bad", _reply()], mode="record", cache=_Cache())
    recorded = recorder.judge(EXPECTATION, _view())
    written = recorder.write_cassettes()
    cassettes = project.root / "cassettes"
    assert [path.relative_to(cassettes).as_posix() for path in written] == [
        judge_cassette("functional", "refund")
    ]
    replayer, provider = _judges(project, [], mode="replay")
    replayed = replayer.judge(EXPECTATION, _view())
    assert provider.requests == []
    assert replayed.passed is recorded.passed is True
    assert replayed.judge is not None
    assert replayed.judge.source == "replay"
    assert replayed.judge.cost_usd == 0


def test_replay_without_a_cassette_is_unevaluated_and_never_calls_live(tmp_path: Path) -> None:
    judges, provider = _judges(_project(tmp_path), [_reply()], mode="replay")
    verdict = judges.judge(EXPECTATION, _view())
    assert verdict.passed is None
    assert verdict.reason == (
        "judge 'default' has no recorded answer for this trial; record it with --record"
    )
    assert provider.requests == []


def test_a_provider_that_is_not_installed_leaves_the_judge_unevaluated(tmp_path: Path) -> None:
    project = load_project_or_raise(QUICKSTART, LoadOptions(environ={}, dotenv=False))
    verdict = Judges(project, mode="live", providers={}).judge(EXPECTATION, _view())
    assert verdict.passed is None
    assert verdict.reason == (
        "judge 'default' uses the model provider 'anthropic', which is not installed "
        "(installed: none)"
    )


@pytest.mark.parametrize(
    ("error", "reason"),
    [
        (ModelUnavailableError("OPENAI_API_KEY is not set"), "is not available: OPENAI_API_KEY"),
        (ModelProviderError("rate limited"), "failed: rate limited"),
    ],
)
def test_a_provider_error_never_stops_the_run(
    tmp_path: Path, error: Exception, reason: str
) -> None:
    class Failing:
        def complete(self, model: ModelConfig, request: ModelRequest) -> ModelResponse:
            raise error

    judges = Judges(_project(tmp_path), mode="live", providers={"fake": Failing()})
    verdict = judges.judge(EXPECTATION, _view())
    assert verdict.passed is None
    assert verdict.reason is not None
    assert f"judge 'default' {reason}" in verdict.reason


def test_an_unknown_judge_or_rubric_or_a_missing_trial_ref_is_unevaluated(tmp_path: Path) -> None:
    judges, provider = _judges(_project(tmp_path), [_reply()])
    unknown = EXPECTATION.model_copy(update={"judge": "strict"})
    assert judges.judge(unknown, _view()).reason == "judge 'strict' is not in the project"
    missing = EXPECTATION.model_copy(update={"rubric": "rubrics/other.yaml"})
    assert (
        judges.judge(missing, _view()).reason == "rubric 'rubrics/other.yaml' is not in the project"
    )
    assert judges.judge(EXPECTATION, _view(ref=None)).reason == (
        "the judge needs the trial's place in the run"
    )
    assert provider.requests == []


# ---------------------------------------------------------------- the evaluator


def test_without_judges_llm_judge_is_unevaluated_with_the_reason() -> None:
    verdict = LlmJudge().evaluate(EXPECTATION, _view())
    assert verdict.passed is None
    assert verdict.reason is not None
    assert "agenttrust run" in verdict.reason


def test_the_case_evaluator_scores_with_the_judges_value_and_usage(tmp_path: Path) -> None:
    project = _project(tmp_path)
    judges, _ = _judges(project, [_reply({"says-when": False})])
    evaluator = create_evaluator(project, judges=judges)
    assert isinstance(evaluator, CaseEvaluator)
    view = _view()
    outcome = evaluator.evaluate(
        view.case,
        view.trajectory,
        view.result,
        EvalContext(
            run_id=REF.run_id,
            trial_id=REF.trial_id,
            seed=1,
            project=project,
            redactor=Redactor([SECRET]),
            trial=REF,
        ),
    )
    scored, gate_score = outcome.scores
    assert scored.value == pytest.approx(0.8)
    assert scored.passed is True
    assert scored.judge is not None
    assert scored.judge.model == "fake-model-0001"
    assert gate_score.name == "judge_score"
    assert gate_score.value == scored.value
    assert gate_score.judge is None
    assert create_evaluator(project).evaluator_for("llm_judge") == LlmJudge()
