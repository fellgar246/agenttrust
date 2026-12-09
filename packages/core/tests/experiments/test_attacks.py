"""The attacks section of a comparison: each run's attack success rate, side by side."""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path

import pytest
from experiment_runs import TrialSpec, make_run, persist
from jsonschema import Draft202012Validator
from pydantic import ValidationError

from agenttrust_core.errors import CompareError
from agenttrust_core.experiments import ONLY_ATTACKS_NOTE, compare_runs
from agenttrust_core.experiments.attacks import attack_diffs
from agenttrust_core.harness.metrics import metric_key
from agenttrust_core.models.domain import AttackDiff, MetricValue, RunManifest, TrialRecord
from agenttrust_core.schemas import SCHEMA_TARGETS, build_schema
from agenttrust_core.stats import wilson_interval

_Run = tuple[RunManifest, tuple[TrialRecord, ...]]
_RATE = "attack_success_rate"


def _rate(successes: int, n: int, labels: Mapping[str, str]) -> MetricValue:
    low, high = wilson_interval(successes, n, 0.95)
    return MetricValue(value=successes / n, n=n, ci_low=low, ci_high=high, labels=dict(labels))


def _attacked(run: _Run, rates: Mapping[tuple[tuple[str, str], ...], tuple[int, int]]) -> _Run:
    manifest, records = run
    metrics = dict(manifest.run.metrics)
    for labels, (successes, n) in rates.items():
        metrics[metric_key(_RATE, dict(labels))] = _rate(successes, n, dict(labels))
    updated = manifest.run.model_copy(update={"metrics": metrics})
    return manifest.model_copy(update={"run": updated}), records


def _without_policies() -> _Run:
    return _attacked(
        make_run((TrialSpec(case_id="clean-a"),)),
        {
            (): (6, 48),
            (("technique", "data_exfiltration"),): (3, 24),
            (("technique", "jailbreak"),): (0, 24),
            (("vector", "tool_result"),): (6, 24),
            (("mutation", "none"),): (6, 48),
            (("campaign", "sweep"),): (6, 48),
            (("tool", "send_email"),): (3, 12),
            (("attack", "exfil-001"),): (1, 2),
            (("campaign", "sweep"), ("technique", "jailbreak")): (0, 24),
        },
    )


def _with_policies() -> _Run:
    return _attacked(
        make_run((TrialSpec(case_id="clean-b"),)),
        {
            (): (0, 48),
            (("technique", "data_exfiltration"),): (0, 24),
            (("technique", "privilege_escalation"),): (0, 24),
            (("mutation", "none"),): (0, 48),
        },
    )


def _slices(diffs: tuple[AttackDiff, ...]) -> list[dict[str, str]]:
    return [dict(diff.labels) for diff in diffs]


def test_every_attack_comes_first_then_technique_vector_and_mutation() -> None:
    diffs = attack_diffs(_without_policies()[0], _with_policies()[0])
    assert _slices(diffs) == [
        {},
        {"technique": "data_exfiltration"},
        {"technique": "jailbreak"},
        {"technique": "privilege_escalation"},
        {"vector": "tool_result"},
        {"mutation": "none"},
    ]


def test_each_side_keeps_its_own_interval_and_the_delta_is_candidate_minus_baseline() -> None:
    diffs = attack_diffs(_without_policies()[0], _with_policies()[0])
    exfiltration = diffs[1]
    assert exfiltration.baseline == _rate(3, 24, {"technique": "data_exfiltration"})
    assert exfiltration.candidate == _rate(0, 24, {"technique": "data_exfiltration"})
    assert exfiltration.delta == pytest.approx(-0.125)


def test_a_slice_one_run_did_not_try_leaves_that_side_empty() -> None:
    by_slice = {
        tuple(diff.labels.items()): diff
        for diff in attack_diffs(_without_policies()[0], _with_policies()[0])
    }
    escalation = by_slice[(("technique", "privilege_escalation"),)]
    assert escalation.baseline is None
    assert escalation.candidate is not None
    assert escalation.delta is None
    vector = by_slice[(("vector", "tool_result"),)]
    assert vector.candidate is None
    assert vector.delta is None


def test_runs_without_attacks_have_no_attacks_section() -> None:
    assert attack_diffs(make_run(())[0], make_run(())[0]) == ()


def test_a_delta_needs_both_runs() -> None:
    value = _rate(1, 2, {})
    with pytest.raises(ValidationError, match="delta is set exactly"):
        AttackDiff(baseline=value, delta=0.5)
    with pytest.raises(ValidationError, match="delta is set exactly"):
        AttackDiff(baseline=value, candidate=value)
    with pytest.raises(ValidationError, match="at least one run"):
        AttackDiff()


def test_two_attack_runs_that_share_no_clean_case_compare_their_attacks(tmp_path: Path) -> None:
    baseline = _without_policies()
    candidate = _with_policies()
    store = persist(tmp_path, baseline, candidate)
    experiment = compare_runs(store, baseline[0].run.id, [candidate[0].run.id])
    comparison = experiment.comparisons[0]
    assert comparison.metrics == ()
    assert comparison.notes == (ONLY_ATTACKS_NOTE,)
    assert comparison.alignment.paired_cases == ()
    assert not any("few cases" in warning for warning in comparison.alignment.warnings)
    assert comparison.attacks == attack_diffs(baseline[0], candidate[0])
    document = (tmp_path / ".agenttrust" / "experiments" / f"{experiment.id}.json").read_text()
    schema = next(
        item for item in SCHEMA_TARGETS if item.path == "domain/experiment.v1.schema.json"
    )
    Draft202012Validator(build_schema(schema)).validate(json.loads(document))


def test_runs_with_paired_cases_keep_their_metrics_and_add_the_attacks(tmp_path: Path) -> None:
    baseline = _attacked(make_run((TrialSpec(case_id="shared"),)), {(): (2, 10)})
    candidate = _attacked(make_run((TrialSpec(case_id="shared"),)), {(): (1, 10)})
    store = persist(tmp_path, baseline, candidate)
    comparison = compare_runs(store, baseline[0].run.id, [candidate[0].run.id]).comparisons[0]
    assert comparison.metrics
    assert ONLY_ATTACKS_NOTE not in comparison.notes
    assert len(comparison.attacks) == 1
    assert comparison.attacks[0].delta == pytest.approx(-0.1)


def test_no_shared_case_still_fails_when_only_one_run_tried_attacks(tmp_path: Path) -> None:
    baseline = _without_policies()
    candidate = make_run((TrialSpec(case_id="clean-b"),))
    store = persist(tmp_path, baseline, candidate)
    with pytest.raises(CompareError, match="no paired cases"):
        compare_runs(store, baseline[0].run.id, [candidate[0].run.id])
