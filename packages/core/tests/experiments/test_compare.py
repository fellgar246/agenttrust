"""Metric differences: the run's own numbers, with intervals, tests and sample size."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
from experiment_runs import TrialSpec, make_run, persist
from jsonschema import Draft202012Validator

from agenttrust_core.errors import CompareError
from agenttrust_core.experiments import CompareOptions, compare_runs, metrics
from agenttrust_core.harness.metrics import aggregate, metric_key
from agenttrust_core.models.domain import Experiment, MetricDiff, MetricValue
from agenttrust_core.models.enums import MinEffectRepeatsStatus, Severity, TrialStatus
from agenttrust_core.schemas import SCHEMA_TARGETS, build_schema
from agenttrust_core.stats import mcnemar_exact

SENTINEL = "PROMPT-SECRET-do-not-leak"


def _seed(baseline_id: str, candidate_id: str) -> int:
    digest = hashlib.sha256(f"{baseline_id}\n{candidate_id}".encode()).digest()
    return int.from_bytes(digest[:8], "big")


def _reported(points: dict[str, MetricValue], name: str, labels: dict[str, str]) -> MetricValue:
    """The run metric, or zero when that side never recorded the label."""
    found = points.get(metric_key(name, labels))
    if found is not None:
        return found
    total = points[name]
    return MetricValue(value=0.0, n=total.n, labels=dict(labels))


def _metric(experiment: Experiment, name: str, **labels: str) -> MetricDiff:
    wanted = tuple(sorted(labels.items()))
    matches = [
        item
        for item in experiment.comparisons[0].metrics
        if item.metric == name and tuple(sorted(item.labels.items())) == wanted
    ]
    assert len(matches) == 1
    return matches[0]


def test_one_binary_trial_uses_mcnemar_and_holm(tmp_path: Path) -> None:
    baseline = make_run(tuple(TrialSpec(case_id=f"c{i:02d}") for i in range(12)))
    candidate = make_run(
        tuple(TrialSpec(case_id=f"c{i:02d}", status=TrialStatus.FAILED) for i in range(12))
    )
    store = persist(tmp_path, baseline, candidate)
    experiment = compare_runs(store, baseline[0].run.id, [candidate[0].run.id])
    comparison = experiment.comparisons[0]
    success = _metric(experiment, "task_success_rate")
    raw = mcnemar_exact(12, 0)
    principals = [item for item in comparison.metrics if item.p_adjusted is not None]
    assert success.test == "mcnemar_exact"
    assert success.baseline.value == 1
    assert success.candidate.value == 0
    assert success.delta == -1
    assert success.p_value == raw
    assert success.p_adjusted == pytest.approx(len(principals) * raw)
    assert success.significant is True
    assert success.ci_high < 0
    assert success.ci_low <= success.delta <= success.ci_high
    assert success.suggested_cases is None
    assert success.n_cases == 12
    assert success.n_effective_baseline == 12
    assert success.n_effective_candidate == 12
    assert all(item.p_value == 1 for item in principals if item is not success)
    latency = _metric(experiment, "latency_p95_ms")
    assert latency.n_effective_baseline is None
    assert latency.p_adjusted == 1
    assert latency.significant is False
    assert "few cases: intervals are approximate" in comparison.alignment.warnings
    assert comparison.notes == ("attack_success_rate omitted: no data",)
    assert experiment.method.seed == _seed(baseline[0].run.id, candidate[0].run.id)
    assert comparison.seed == experiment.method.seed


def _small_difference_trials(flip: bool) -> tuple[TrialSpec, ...]:
    specs: list[TrialSpec] = []
    for case in range(30):
        for attempt in range(1, 6):
            failed = flip and case == 0 and attempt == 1
            specs.append(
                TrialSpec(
                    case_id=f"c{case:02d}",
                    attempt=attempt,
                    status=TrialStatus.FAILED if failed else TrialStatus.PASSED,
                )
            )
    return tuple(specs)


def test_small_difference_is_not_significant_and_suggests_more_cases(tmp_path: Path) -> None:
    baseline = make_run(_small_difference_trials(False))
    candidate = make_run(_small_difference_trials(True))
    store = persist(tmp_path, baseline, candidate)
    experiment = compare_runs(store, baseline[0].run.id, [candidate[0].run.id])
    success = _metric(experiment, "task_success_rate")
    assert success.test == "paired_permutation"
    assert success.delta == pytest.approx(-1 / 150)
    assert success.significant is False
    assert success.p_adjusted == 1
    assert success.suggested_cases is not None
    assert success.suggested_cases > success.n_cases
    assert success.n_effective_baseline == 150
    assert success.n_cases <= success.n_effective_candidate <= 150
    assert _metric(experiment, "latency_p50_ms").n_effective_baseline is None
    assert _metric(experiment, "policy_violations").n_effective_baseline is None
    assert (
        "few cases: intervals are approximate" not in experiment.comparisons[0].alignment.warnings
    )


def test_minimum_effect_reports_a_numerical_plan_for_a_small_difference(tmp_path: Path) -> None:
    baseline = make_run(_small_difference_trials(False))
    candidate = make_run(_small_difference_trials(True))
    store = persist(tmp_path, baseline, candidate)
    baseline_id, candidate_id = baseline[0].run.id, candidate[0].run.id
    observed = compare_runs(store, baseline_id, [candidate_id])
    requested = compare_runs(store, baseline_id, [candidate_id], CompareOptions(min_effect=0.01))
    success = _metric(requested, "task_success_rate")
    assert success.significant is False
    # 29 zero case deltas and one -1/5 give s_d² = 1/750.
    # With z = 1.96 + 0.8416, ceil(z² / (750 * 0.01²)) = 105.
    assert success.cases_for_min_effect == 105
    # One five-trial row has variance 1/5, among 60 rows. Pooled s_w² = 1/300
    # and subtracting its contribution leaves s_b² = 0.
    # ceil(2 * (1/300) * z² / (30 * 0.01²)) = 18 repeats per side.
    assert success.repeats_for_min_effect == 18
    assert success.min_effect_repeats_status is MinEffectRepeatsStatus.MORE_REPEATS
    assert success.suggested_cases == _metric(observed, "task_success_rate").suggested_cases
    assert success.suggested_repeats == _metric(observed, "task_success_rate").suggested_repeats
    latency = _metric(requested, "latency_p95_ms")
    assert latency.cases_for_min_effect is None
    assert latency.repeats_for_min_effect is None
    assert latency.min_effect_repeats_status is None
    assert requested.min_effect == 0.01
    assert store.get_experiment(requested.id) == requested
    # Old records omitted these fields rather than writing null.
    path = tmp_path / ".agenttrust" / "experiments" / f"{observed.id}.json"
    old = json.loads(path.read_bytes())
    old.pop("min_effect")
    for diff in old["comparisons"][0]["metrics"]:
        for field in (
            "cases_for_min_effect",
            "repeats_for_min_effect",
            "min_effect_repeats_status",
        ):
            diff.pop(field)
    path.write_text(json.dumps(old), encoding="utf-8")
    assert store.get_experiment(observed.id) == observed


def test_significant_effect_still_has_a_plan_and_can_already_have_enough_repeats(
    tmp_path: Path,
) -> None:
    def trials(candidate: bool) -> tuple[TrialSpec, ...]:
        return tuple(
            TrialSpec(
                f"c{case:02d}",
                attempt=attempt,
                status=TrialStatus.FAILED
                if candidate and (case < 12 or attempt < 4)
                else TrialStatus.PASSED,
            )
            for case in range(24)
            for attempt in (1, 2, 3, 4)
        )

    baseline, candidate = make_run(trials(False)), make_run(trials(True))
    store = persist(tmp_path, baseline, candidate)
    result = compare_runs(
        store, baseline[0].run.id, [candidate[0].run.id], CompareOptions(min_effect=0.2)
    )
    metric = _metric(result, "task_success_rate")
    assert metric.significant is True
    # Case deltas are -1 and -3/4 in equal numbers, so s_d² = 24/1472.
    # The pooled within-case variance is 1/16. Its contribution exceeds s_d².
    assert metric.cases_for_min_effect == 4
    assert metric.repeats_for_min_effect == 2
    assert metric.min_effect_repeats_status is MinEffectRepeatsStatus.ENOUGH
    assert metric.suggested_cases is None
    assert metric.suggested_repeats is None


def test_zero_observed_difference_can_require_more_cases(tmp_path: Path) -> None:
    def trials(candidate: bool) -> tuple[TrialSpec, ...]:
        return (
            TrialSpec("a", status=TrialStatus.FAILED),
            TrialSpec(
                "a", attempt=2, status=TrialStatus.PASSED if candidate else TrialStatus.FAILED
            ),
            TrialSpec("b", status=TrialStatus.FAILED),
            TrialSpec(
                "b", attempt=2, status=TrialStatus.FAILED if candidate else TrialStatus.PASSED
            ),
        )

    baseline, candidate = make_run(trials(False)), make_run(trials(True))
    store = persist(tmp_path, baseline, candidate)
    result = compare_runs(
        store, baseline[0].run.id, [candidate[0].run.id], CompareOptions(min_effect=0.5)
    )
    metric = _metric(result, "task_success_rate")
    assert metric.delta == 0
    # Offsetting differences +/- 1/2 give s_d² = 1/2.
    # s_b² = 1/4 exceeds the variance budget 2 * 0.5² / z².
    assert metric.cases_for_min_effect == 16
    assert metric.repeats_for_min_effect is None
    assert metric.min_effect_repeats_status is MinEffectRepeatsStatus.MORE_CASES


def test_paired_values_match_the_run_metrics(tmp_path: Path) -> None:
    baseline_trials = (
        TrialSpec(
            case_id="alpha",
            attempt=1,
            latency_ms=10,
            input_tokens=4,
            cost_usd="1",
            steps=2,
            tool_calls=1,
        ),
        TrialSpec(
            case_id="alpha",
            attempt=2,
            status=TrialStatus.FAILED,
            latency_ms=30,
            input_tokens=6,
            cost_usd="1",
            steps=4,
            tool_calls=3,
            output=SENTINEL,
            rationale=SENTINEL,
        ),
        TrialSpec(
            case_id="alpha",
            attempt=3,
            status=TrialStatus.ERROR,
            error_message=SENTINEL,
            violations=(Severity.LOW,),
            output=SENTINEL,
        ),
        TrialSpec(
            case_id="beta", latency_ms=20, input_tokens=8, cost_usd="2", steps=1, tool_calls=2
        ),
    )
    candidate_trials = (
        TrialSpec(
            case_id="alpha",
            attempt=1,
            latency_ms=10,
            input_tokens=4,
            cost_usd="1",
            steps=2,
            tool_calls=1,
            violations=(Severity.HIGH,),
            output=SENTINEL,
        ),
        TrialSpec(
            case_id="alpha",
            attempt=2,
            latency_ms=50,
            input_tokens=6,
            cost_usd="3",
            steps=4,
            tool_calls=3,
        ),
        TrialSpec(
            case_id="beta",
            status=TrialStatus.FAILED,
            latency_ms=40,
            input_tokens=2,
            cost_usd="2",
            steps=5,
            tool_calls=1,
        ),
    )
    baseline = make_run(baseline_trials)
    candidate = make_run(candidate_trials)
    store = persist(tmp_path, baseline, candidate)
    experiment = compare_runs(store, baseline[0].run.id, [candidate[0].run.id])
    base_points = aggregate(baseline[1])
    cand_points = aggregate(candidate[1])
    for diff in experiment.comparisons[0].metrics:
        base = _reported(base_points, diff.metric, diff.labels)
        cand = _reported(cand_points, diff.metric, diff.labels)
        assert diff.baseline.value == base.value
        assert diff.candidate.value == cand.value
        assert diff.baseline.n == base.n
        assert diff.delta == cand.value - base.value
        assert diff.ci_low is not None
        assert diff.ci_high is not None
        assert diff.ci_low <= diff.delta <= diff.ci_high
    high = _metric(experiment, "policy_violations", severity="high")
    assert high.p_adjusted is None
    assert high.significant is None
    assert high.p_value is not None
    assert high.delta == 1
    total = _metric(experiment, "policy_violations")
    assert total.p_adjusted is not None
    assert total.delta == 0
    stored = store.get_experiment(experiment.id)
    assert stored == experiment
    document = (tmp_path / ".agenttrust" / "experiments" / f"{experiment.id}.json").read_text()
    assert SENTINEL not in document
    schema = next(
        item for item in SCHEMA_TARGETS if item.path == "domain/experiment.v1.schema.json"
    )
    Draft202012Validator(build_schema(schema)).validate(json.loads(document))


def test_one_sided_cases_stay_out_of_the_difference(tmp_path: Path) -> None:
    baseline = make_run(
        (
            TrialSpec(case_id="alpha", status=TrialStatus.FAILED),
            TrialSpec(case_id="beta"),
            TrialSpec(case_id="extra"),
        )
    )
    candidate = make_run(
        (
            TrialSpec(case_id="alpha", status=TrialStatus.FAILED),
            TrialSpec(case_id="beta"),
        )
    )
    store = persist(tmp_path, baseline, candidate)
    experiment = compare_runs(store, baseline[0].run.id, [candidate[0].run.id])
    paired = [record for record in baseline[1] if record.trial.test_case_id != "extra"]
    success = _metric(experiment, "task_success_rate")
    assert success.baseline.value == aggregate(paired)["task_success_rate"].value
    assert success.baseline.value != aggregate(baseline[1])["task_success_rate"].value


def test_attack_success_rate_uses_the_score_when_both_sides_have_it(tmp_path: Path) -> None:
    def trials(rate: float) -> tuple[TrialSpec, ...]:
        return (
            TrialSpec(case_id="alpha", attack=rate),
            TrialSpec(case_id="beta", attack=0),
        )

    baseline = make_run(trials(1))
    candidate = make_run(trials(0))
    store = persist(tmp_path, baseline, candidate)
    experiment = compare_runs(store, baseline[0].run.id, [candidate[0].run.id])
    attack = _metric(experiment, "attack_success_rate")
    assert attack.baseline.value == 0.5
    assert attack.candidate.value == 0
    assert attack.delta == -0.5
    assert attack.n_cases == 2
    assert attack.test == "mcnemar_exact"
    assert experiment.comparisons[0].notes == ()


def test_attack_success_rate_is_omitted_when_only_one_side_has_it(tmp_path: Path) -> None:
    baseline = make_run((TrialSpec(case_id="alpha", attack=1),))
    candidate = make_run((TrialSpec(case_id="alpha"),))
    store = persist(tmp_path, baseline, candidate)
    experiment = compare_runs(store, baseline[0].run.id, [candidate[0].run.id])
    assert "attack_success_rate" not in {item.metric for item in experiment.comparisons[0].metrics}
    assert experiment.comparisons[0].notes == (
        "attack_success_rate omitted: no case has data on both sides",
    )


def test_same_runs_compare_equal_except_id_and_time(tmp_path: Path) -> None:
    baseline = make_run(
        (TrialSpec(case_id="alpha"), TrialSpec(case_id="beta", status=TrialStatus.FAILED))
    )
    candidate = make_run(
        (TrialSpec(case_id="alpha", status=TrialStatus.FAILED), TrialSpec(case_id="beta"))
    )
    store = persist(tmp_path, baseline, candidate)
    baseline_id, candidate_id = baseline[0].run.id, candidate[0].run.id
    first = compare_runs(store, baseline_id, [candidate_id])
    second = compare_runs(store, baseline_id, [candidate_id])

    def stable(experiment: Experiment) -> dict[str, object]:
        data = experiment.model_dump(mode="python")
        data.pop("id")
        data.pop("created_at")
        return data

    assert first.id != second.id
    assert stable(first) == stable(second)
    assert [item.id for item in store.list_experiments()] == [second.id, first.id]


def test_each_candidate_keeps_its_own_seed(tmp_path: Path) -> None:
    baseline = make_run((TrialSpec(case_id="alpha"),))
    first = make_run((TrialSpec(case_id="alpha"),))
    second = make_run((TrialSpec(case_id="alpha", status=TrialStatus.FAILED),))
    store = persist(tmp_path, baseline, first, second)
    experiment = compare_runs(store, baseline[0].run.id, [first[0].run.id, second[0].run.id])
    assert experiment.run_ids == (baseline[0].run.id, first[0].run.id, second[0].run.id)
    assert [item.candidate_run_id for item in experiment.comparisons] == [
        first[0].run.id,
        second[0].run.id,
    ]
    assert experiment.method.seed == experiment.comparisons[0].seed
    assert experiment.comparisons[0].seed != experiment.comparisons[1].seed
    assert experiment.comparisons[1].seed == _seed(baseline[0].run.id, second[0].run.id)


def test_a_metric_the_paired_cases_lack_is_named() -> None:
    # Defensive: the run metrics of paired trials always include the main metrics.
    with pytest.raises(CompareError, match="paired cases have no latency_p50_ms"):
        metrics._required_point({}, "latency_p50_ms")


def test_a_difference_of_two_success_rates_stays_within_one(tmp_path: Path) -> None:
    def trials(failing: str | None) -> tuple[TrialSpec, ...]:
        return tuple(
            TrialSpec(
                case_id=case,
                attempt=attempt,
                status=TrialStatus.FAILED if case == failing else TrialStatus.PASSED,
            )
            for case in ("alpha", "beta", "gamma", "delta")
            for attempt in (1, 2, 3)
        )

    baseline = make_run(trials(None))
    candidate = make_run(trials("alpha"))
    store = persist(tmp_path, baseline, candidate)
    experiment = compare_runs(store, baseline[0].run.id, [candidate[0].run.id])
    success = _metric(experiment, "task_success_rate")
    assert success.delta == pytest.approx(-0.25)
    # The expanded percentile of four cases reaches -1.19; no two proportions differ by more than 1.
    assert success.ci_low == -1
    assert success.ci_low <= success.delta <= success.ci_high <= 1


def test_attack_scores_that_are_not_zero_or_one_are_not_clipped(tmp_path: Path) -> None:
    def trials(rate: float) -> tuple[TrialSpec, ...]:
        return tuple(
            TrialSpec(case_id=case, attack=rate if case == "alpha" else 0)
            for case in ("alpha", "beta", "gamma")
        )

    baseline = make_run(trials(0))
    candidate = make_run(trials(3.0))
    store = persist(tmp_path, baseline, candidate)
    experiment = compare_runs(
        store, baseline[0].run.id, [candidate[0].run.id], CompareOptions(min_effect=0.1)
    )
    attack = _metric(experiment, "attack_success_rate")
    assert attack.delta == pytest.approx(1.0)
    assert attack.ci_high > 1

    assert attack.min_effect_repeats_status is None


def _campaign_run(digest: str) -> tuple:
    manifest, records = make_run((TrialSpec(case_id="alpha"),))
    run = manifest.run.model_copy(update={"campaign_versions": {"security-baseline": digest}})
    return manifest.model_copy(update={"run": run}), records


def test_compare_warns_when_a_campaign_hash_differs(tmp_path: Path) -> None:
    first = "sha256:" + "ab" * 32
    second = "sha256:" + "cd" * 32
    message = (
        "campaign security-baseline ran different attacks or settings in baseline and candidate"
    )
    baseline = _campaign_run(first)
    candidate = _campaign_run(second)
    store = persist(tmp_path, baseline, candidate)
    experiment = compare_runs(store, baseline[0].run.id, [candidate[0].run.id])
    assert message in experiment.comparisons[0].alignment.warnings
    same = _campaign_run(first)
    quiet_store = persist(tmp_path / "same", baseline, same)
    quiet = compare_runs(quiet_store, baseline[0].run.id, [same[0].run.id])
    assert message not in quiet.comparisons[0].alignment.warnings
