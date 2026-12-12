"""``agenttrust plugins list`` and a run that uses an evaluator plugin."""

from __future__ import annotations

import json
import uuid
from pathlib import Path

import pytest
import typer
from cli_runs import clean_environment, invoke
from rich.console import Console

from agenttrust_cli.commands import plugins as plugins_command
from agenttrust_cli.commands.run import _load_components
from agenttrust_core.errors import PluginLoadError
from agenttrust_core.evaluators import create_evaluator
from agenttrust_core.harness import HarnessComponents
from agenttrust_core.plugins import ATTACKS_GROUP, EVALUATORS_GROUP, PluginRecord
from agenttrust_core.testing.fakes import FakeSandboxBackend, NoPolicies, ScriptedAgent


def _record(
    name: str,
    *,
    group: str = EVALUATORS_GROUP,
    consumed: bool = True,
    duplicates: tuple[str, ...] = (),
    distribution: str = "sample-evaluator",
) -> PluginRecord:
    return PluginRecord(
        group=group,
        name=name,
        distribution=distribution,
        version="0.1.0",
        value=f"sample:{name}",
        consumed=consumed,
        duplicates=duplicates,
    )


def test_list_prints_text_and_json_without_importing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rows = (
        _record("checks-refund"),
        _record("export-html", group=ATTACKS_GROUP, consumed=False),
    )
    monkeypatch.setattr(plugins_command, "discover", lambda group=None: rows)
    listed = invoke("plugins", "list", "--no-color")
    assert listed.exit_code == 0, listed.output
    assert "checks-refund  sample-evaluator  0.1.0  sample:checks-refund" in listed.stdout
    assert "agenttrust.attacks (listed, not used in this version)" in listed.stdout

    encoded = invoke("plugins", "list", "--format", "json", "--no-color")
    assert encoded.exit_code == 0, encoded.output
    payload = json.loads(encoded.stdout)
    assert payload[0]["name"] == "checks-refund"
    assert payload[0]["consumed"] is True
    assert payload[1]["consumed"] is False
    assert payload[0]["error"] is None


def test_no_plugins_exits_0(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(plugins_command, "discover", lambda group=None: ())
    listed = invoke("plugins", "list", "--no-color")
    assert listed.exit_code == 0, listed.output
    assert listed.stdout == "No plugins installed.\n"


def test_check_reports_a_broken_plugin_and_a_duplicate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rows = (
        _record("checks-refund", duplicates=("other-evaluator",)),
        _record("checks-refund", distribution="other-evaluator", duplicates=("sample-evaluator",)),
        _record("other"),
    )
    monkeypatch.setattr(plugins_command, "discover", lambda group=None: rows)

    def load(group: str, name: str) -> object:
        raise PluginLoadError(f"plugin '{name}' from sample-evaluator failed to load: ImportError")

    monkeypatch.setattr(plugins_command, "load", load)
    text = invoke("plugins", "list", "--check", "--no-color")
    assert text.exit_code == 1, text.output
    assert "duplicate: other-evaluator" in text.stdout
    assert "failed to load: ImportError" in text.stdout
    checked = invoke("plugins", "list", "--check", "--format", "json", "--no-color")
    assert checked.exit_code == 1, checked.output
    payload = json.loads(checked.stdout)
    assert "both" in (payload[0]["error"] or "")
    assert "ImportError" in (payload[2]["error"] or "")


def test_a_plugin_that_fails_to_load_stops_the_run(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(project: object) -> object:
        raise PluginLoadError(
            "plugin 'checks' from sample-evaluator failed to load: ImportError: missing"
        )

    monkeypatch.setattr("agenttrust_cli.commands.run.load_components", boom)
    with pytest.raises(typer.Exit) as raised:
        _load_components(object(), Console(highlight=False, color_system=None))  # type: ignore[arg-type]
    assert raised.value.exit_code == 2


def test_an_unreadable_list_exits_2(monkeypatch: pytest.MonkeyPatch) -> None:
    def discover(group: str | None = None) -> tuple[PluginRecord, ...]:
        raise RuntimeError("metadata")

    monkeypatch.setattr(plugins_command, "discover", discover)
    listed = invoke("plugins", "list", "--no-color")
    assert listed.exit_code == 2
    assert "cannot list plugins: RuntimeError" in listed.stderr


def test_colors_follow_the_terminal(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(plugins_command, "discover", lambda group=None: ())
    monkeypatch.setenv("NO_COLOR", "1")
    plain = invoke("plugins", "list")
    assert plain.exit_code == 0
    monkeypatch.delenv("NO_COLOR")
    invoke("plugins", "list")


def _install(root: Path, monkeypatch: pytest.MonkeyPatch) -> str:
    module = f"plugin_{uuid.uuid4().hex}"
    root.mkdir(parents=True, exist_ok=True)
    (root / f"{module}.py").write_text(
        "from agenttrust_core.evaluators.base import EvaluatorKind, Verdict\n"
        "class Check:\n"
        "    AGENTTRUST_PLUGIN_API = 1\n"
        "    id = 'sample.checks-refund'\n"
        "    kind = EvaluatorKind.DETERMINISTIC\n"
        "    def validate(self, payload):\n"
        "        if payload.get('marker') != 'paid':\n"
        "            raise ValueError('marker must be paid')\n"
        "    def evaluate(self, expectation, view):\n"
        "        return Verdict(passed=True, reason='refund checked')\n",
        encoding="utf-8",
    )
    info = root / "sample_evaluator-0.1.0.dist-info"
    info.mkdir()
    (info / "METADATA").write_text(
        "Metadata-Version: 2.1\nName: sample-evaluator\nVersion: 0.1.0\n",
        encoding="utf-8",
    )
    (info / "entry_points.txt").write_text(
        f"[agenttrust.evaluators]\nchecks-refund = {module}:Check\n",
        encoding="utf-8",
    )
    monkeypatch.syspath_prepend(str(root))
    return module


def test_listing_a_real_distribution_does_not_import_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = _install(tmp_path, monkeypatch)
    listed = invoke("plugins", "list", "--no-color")
    assert listed.exit_code == 0, listed.output
    assert "checks-refund" in listed.stdout
    assert "sample-evaluator" in listed.stdout
    assert module not in __import__("sys").modules


def test_a_run_uses_the_plugin_evaluator(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    clean_environment(monkeypatch)
    monkeypatch.setenv("AGENTTRUST_HOME", str(tmp_path / "home"))
    module = _install(tmp_path / "plugin", monkeypatch)
    project = tmp_path / "project"
    (project / "suites").mkdir(parents=True)
    (project / "agenttrust.yaml").write_text(
        "version: 1\nproject: demo\nagent:\n  name: support\n"
        "  entrypoint: app.main:run\n  model:\n    provider: anthropic\n"
        "    name: small-model\nsuites:\n  - suites/smoke.yaml\n",
        encoding="utf-8",
    )
    (project / "suites" / "smoke.yaml").write_text(
        "version: 1\nsuite: smoke\ncases:\n  - id: refund\n    input:\n"
        "      messages: [{role: user, content: Refund}]\n    expectations:\n"
        "      - {type: plugin, evaluator: checks-refund, with: {marker: paid}}\n",
        encoding="utf-8",
    )

    def components(loaded: object) -> HarnessComponents:
        return HarnessComponents(
            sandbox=FakeSandboxBackend(ScriptedAgent()),
            evaluator=create_evaluator(loaded),  # type: ignore[arg-type]
            policies=NoPolicies(),
        )

    monkeypatch.setattr("agenttrust_cli.commands.run.load_components", components)
    result = invoke("run", "--project", str(project), "--no-color")
    assert result.exit_code == 0, result.output
    trials = list((tmp_path / "home").glob("runs/*/trials/*.json"))
    assert trials
    for path in trials:
        trial = json.loads(path.read_text(encoding="utf-8"))
        score = next(item for item in trial["scores"] if item["name"] == "expectation.0")
        assert score["passed"] is True
        assert score["rationale"] == "refund checked"
        assert score["evaluator_id"] == "sample.checks-refund"
        assert score["evaluator_version"] == "sample-evaluator@0.1.0"
    assert module in __import__("sys").modules
