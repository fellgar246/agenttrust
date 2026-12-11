"""The refund-quality labels are unlabeled and match the generator."""

from __future__ import annotations

import sys
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from types import ModuleType

import yaml

from agenttrust_core.config import LoadOptions, load_project
from agenttrust_core.judges.dataset import secret_kinds
from agenttrust_core.models.config.calibration import CalibrationLabelsFile
from agenttrust_core.redaction import Redactor
from agenttrust_core.redaction.scan import find_in_text

EXAMPLE = Path(__file__).resolve().parents[2] / "examples" / "langgraph-support"
LABELS = "calibrations/rubrics/refund_quality/labels.yaml"


def _builder() -> ModuleType:
    path = EXAMPLE / "tools" / "build_refund_labels.py"
    spec = spec_from_file_location("build_refund_labels", path)
    assert spec is not None
    assert spec.loader is not None
    module = module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_the_refund_labels_are_unlabeled_and_match_the_generator() -> None:
    builder = _builder()
    fresh = CalibrationLabelsFile.model_validate(yaml.safe_load(builder.render()))
    result = load_project(EXAMPLE, LoadOptions(environ={}, dotenv=False))
    assert result.project is not None
    assert [issue for issue in result.issues if issue.path == LABELS] == []
    labels = result.project.calibrations[LABELS].model
    assert len(labels.examples) >= 100
    assert [item.id for item in labels.examples] == [item.id for item in fresh.examples]
    for committed, generated in zip(labels.examples, fresh.examples, strict=True):
        assert committed.passed is None
        assert committed.trial == generated.trial
    redactor = Redactor()
    for example in labels.examples:
        assert secret_kinds(example.trial, redactor) == ()
    assert find_in_text((EXAMPLE / LABELS).read_text(encoding="utf-8")) == ()
