"""Secrets in the CLI: ``.env`` values, literal keys and redacted log output."""

from __future__ import annotations

import json
import logging
import shutil
from pathlib import Path

import pytest
from typer.testing import CliRunner

from agenttrust_cli.logs import capture_log, configure_logging
from agenttrust_cli.main import app
from agenttrust_core.logging import ROOT_LOGGER_NAME
from agenttrust_core.redaction import REDACTED

REPO = Path(__file__).resolve().parents[3]
CANARY = "sk-proj-AT-CANARY-" + "cli4f7a9c2e81b3"
PARAMS = "    params:\n"

runner = CliRunner()


@pytest.fixture(autouse=True)
def _plain_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("CI", "NO_COLOR", "FORCE_COLOR", "OPENAI_API_KEY", "AGENT_MODEL"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def project(tmp_path: Path) -> Path:
    root = Path(shutil.copytree(REPO / "examples" / "quickstart", tmp_path / "quickstart"))
    (root / ".env").unlink(missing_ok=True)
    manifest = root / "agenttrust.yaml"
    text = manifest.read_text(encoding="utf-8")
    assert text.count(PARAMS) == 1
    key = "      api_key: ${secret:OPENAI_API_KEY}\n"
    manifest.write_text(text.replace(PARAMS, PARAMS + key), encoding="utf-8")
    return root


def _validate(project: Path, *args: str) -> tuple[int, str]:
    result = runner.invoke(app, ["validate", "--project", str(project), *args])
    return result.exit_code, result.output


def test_dotenv_supplies_variables(project: Path) -> None:
    code, output = _validate(project, "--strict-env")
    assert code == 1
    assert "variable 'OPENAI_API_KEY' is not set" in output
    (project / ".env").write_text(f"OPENAI_API_KEY={CANARY}\n", encoding="utf-8")
    code, output = _validate(project, "--strict-env", "--format", "json")
    assert code == 0, output
    report = json.loads(output)
    assert report["summary"]["errors"] == 0
    assert [i["code"] for i in report["issues"]] == ["CFG-W01"]  # api_key: provider-specific
    assert CANARY not in output


def test_literal_key_is_a_warning_without_the_value(project: Path) -> None:
    manifest = project / "agenttrust.yaml"
    content = manifest.read_text(encoding="utf-8")
    manifest.write_text(content.replace("${secret:OPENAI_API_KEY}", CANARY), encoding="utf-8")
    code, output = _validate(project)
    assert code == 0
    assert "warning[CFG-W04] value looks like a real OpenAI API key" in output
    assert "move it to .env or the environment" in output
    assert CANARY not in output


def test_logs_redact_the_secrets_a_command_loaded(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (project / ".env").write_text(f"OPENAI_API_KEY={CANARY}\n", encoding="utf-8")
    assert _validate(project)[0] == 0
    logging.getLogger(f"{ROOT_LOGGER_NAME}.test").warning("request with key=%s", CANARY)
    captured = capsys.readouterr()
    assert f"WARNING agenttrust.test: request with key={REDACTED}" in captured.err
    assert CANARY not in captured.err + captured.out


def test_configure_logging_installs_one_handler() -> None:
    configure_logging()
    configure_logging(logging.INFO)
    logger = logging.getLogger(ROOT_LOGGER_NAME)
    assert sum(type(h).__name__ == "_StderrHandler" for h in logger.handlers) == 1
    assert logger.level == logging.INFO
    configure_logging()


def test_capture_log_collects_info_without_raising_the_terminal_level(
    capsys: pytest.CaptureFixture[str],
) -> None:
    logger = logging.getLogger(f"{ROOT_LOGGER_NAME}.test")
    configure_logging()
    with capture_log() as buffer:
        logger.info("trial %s passed", "t1")
    assert logging.getLogger(ROOT_LOGGER_NAME).level == logging.WARNING  # restored
    assert buffer.getvalue().endswith("INFO agenttrust.test: trial t1 passed\n")
    assert capsys.readouterr().err == ""  # stderr still shows warnings only


def test_capture_log_keeps_a_lower_level() -> None:
    configure_logging(logging.DEBUG)
    try:
        with capture_log() as buffer:
            assert logging.getLogger(ROOT_LOGGER_NAME).level == logging.DEBUG
            logging.getLogger(f"{ROOT_LOGGER_NAME}.test").debug("not for the run log")
        assert buffer.getvalue() == ""
    finally:
        configure_logging()
