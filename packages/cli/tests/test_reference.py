"""The checked-in CLI reference and examples describe the parser's public interface."""

from __future__ import annotations

import re
import runpy
import shlex
import sys
from pathlib import Path
from string import Template

import pytest
import typer
from typer import _click
from typer._click.exceptions import NoSuchOption
from typer.main import get_command
from typer.testing import CliRunner

from agenttrust_cli import reference
from agenttrust_cli.main import app
from agenttrust_cli.messages import text
from agenttrust_core.redaction.scan import scan_text

ROOT = Path(__file__).resolve().parents[3]
EXAMPLE_VARIABLES = {
    "ID": "gdc_00000000000000000000000001",
    "UTC": "2099-01-01T00:00:00Z",
}


def _parse(command: _click.Command, path: tuple[str, ...], example: str) -> dict[str, object]:
    tokens = shlex.split(example)
    assert tuple(tokens[: len(path)]) == path
    arguments = [Template(token).substitute(EXAMPLE_VARIABLES) for token in tokens[len(path) :]]
    with command.make_context(" ".join(path), arguments) as context:
        return dict(context.params)


def test_all_visible_leaf_examples_parse_without_executing_commands() -> None:
    paths = []
    for path, command in reference.visible_commands(get_command(app), ("agenttrust",)):
        if getattr(command, "commands", None) is not None:
            assert not reference.command_examples(command)
            continue
        paths.append(path)
        examples = reference.command_examples(command)
        assert examples, path
        for example in examples:
            _parse(command, path, example)
    assert len(paths) == 31


def test_parser_rejects_an_unknown_option_and_handles_shell_quoting() -> None:
    root = get_command(app)
    command = root.commands["gate"].commands["override"]  # type: ignore[attr-defined]
    path = ("agenttrust", "gate", "override")
    example = (
        'agenttrust gate override "$ID" --expires "$UTC" --approver qa '
        '--justification "Approved exception"'
    )
    parsed = _parse(command, path, example)
    assert parsed["justification"] == "Approved exception"
    assert parsed["decision"] == EXAMPLE_VARIABLES["ID"]
    with pytest.raises(NoSuchOption, match="--unknown-option"):
        _parse(command, path, example + " --unknown-option")


def test_checked_in_reference_matches_and_has_no_local_paths_or_secrets() -> None:
    expected = reference.render_reference()
    assert (ROOT / reference.REFERENCE).read_bytes() == expected.encode("utf-8"), text(
        "reference.stale"
    )
    assert not re.search(r"(?<![a-z:/])/(?:Users|home|private|tmp)/", expected)
    assert not scan_text(expected, "cli.md")
    assert expected.count("## `agenttrust`") == 1
    assert "## `agenttrust --version`" not in expected


def test_check_detects_missing_and_stale_output(
    tmp_path: Path, capsys: pytest.CaptureFixture
) -> None:
    path = tmp_path / "cli.md"
    assert reference.main(["--check"], destination=path) == 1
    assert not path.exists()
    assert reference.main([], destination=path) == 0
    assert reference.main(["--check"], destination=path) == 0
    path.write_bytes(b"old docs")
    assert reference.main(["--check"], destination=path) == 1
    assert path.read_bytes() == b"old docs"
    assert capsys.readouterr().err.count(text("reference.stale")) == 2


def test_module_entry_point_checks_the_repo_reference(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(ROOT)
    monkeypatch.setattr(sys, "argv", ["agenttrust_cli.reference", "--check"])
    with pytest.raises(SystemExit) as result:
        runpy.run_path(str(reference.__file__), run_name="__main__")
    assert result.value.code == 0


def test_reference_ignores_terminal_settings_and_environment_values(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.setenv("TERM", "xterm-256color")
    monkeypatch.setenv("COLUMNS", "140")
    expected = reference.render_reference()
    monkeypatch.setenv("NO_COLOR", "1")
    monkeypatch.setenv("TERM", "dumb")
    monkeypatch.setenv("COLUMNS", "53")
    monkeypatch.setenv("AGENTTRUST_HOME", str(tmp_path))
    monkeypatch.setenv("CI", "true")
    assert reference.render_reference() == expected


def test_compare_help_keeps_each_example_on_one_line_at_eighty_columns(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("FORCE_COLOR", raising=False)
    result = CliRunner().invoke(
        app, ["compare", "--help"], env={"NO_COLOR": "1", "COLUMNS": "80", "TERM": "dumb"}
    )
    assert result.exit_code == 0, result.stdout
    lines = [line.strip() for line in result.stdout.splitlines()]
    start = lines.index(text("examples.heading"))
    assert lines[start + 1 : start + 3] == [
        "agenttrust compare tag:before latest",
        "agenttrust compare tag:before latest --format html --output diff.html",
    ]
    assert "\x1b" not in result.stdout


def test_hidden_commands_and_options_are_excluded(monkeypatch: pytest.MonkeyPatch) -> None:
    alternate = typer.Typer()

    @alternate.callback()
    def root() -> None:
        pass

    @alternate.command("visible")
    def visible(
        internal: str = typer.Option(hidden=True),
        label: str = typer.Option(default_factory=lambda: "dynamic"),
        shown: str = typer.Option("fallback", show_default="configured value"),
    ) -> None:
        pass

    @alternate.command("hidden-command", hidden=True)
    def hidden() -> None:
        pass

    @alternate.command("empty", add_help_option=False)
    def empty() -> None:
        pass

    monkeypatch.setattr(reference, "app", alternate)
    monkeypatch.setattr(
        reference, "TOP_LEVEL_COMMANDS", {"visible": visible, "hidden-command": hidden}
    )
    document = reference.render_reference()
    assert "`agenttrust visible`" in document
    assert "`agenttrust empty`" in document
    assert "hidden-command" not in document
    assert "--internal" not in document
    assert "Computed at runtime" in document
    assert "configured value" in document
