"""``run --record`` and ``--model-mode``: cassettes written, replayed and refused."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from cli_runs import (
    GOOD,
    clean_environment,
    copy_quickstart,
    edit,
    invoke,
    manifest,
    run_dirs,
    use_backend,
)

from agenttrust_core.llm import read_cassette
from agenttrust_core.llm.lock import file_digest
from agenttrust_core.testing.fakes import FakeModelProvider, FakeSandboxBackend, ScriptedAgent

THINKING = ScriptedAgent(tool_calls=GOOD.tool_calls, model_prompts=("plan", "answer"))
CASES = ("order-status", "refund-happy-path", "refund-unknown-order", "refund-wrong-email")


@pytest.fixture(autouse=True)
def _plain(monkeypatch: pytest.MonkeyPatch) -> None:
    clean_environment(monkeypatch)
    use_backend(monkeypatch, FakeSandboxBackend(THINKING))


@pytest.fixture
def provider(monkeypatch: pytest.MonkeyPatch) -> FakeModelProvider:
    fake = FakeModelProvider(lambda request: f"model says {request.messages[-1].content}")
    monkeypatch.setattr(
        "agenttrust_cli.commands.run.default_providers", lambda secret: {"anthropic": fake}
    )
    return fake


@pytest.fixture
def project(tmp_path: Path) -> Path:
    return copy_quickstart(tmp_path)


def _trials(run: Path) -> dict[tuple[str, int, str | None], dict[str, Any]]:
    found: dict[tuple[str, int, str | None], dict[str, Any]] = {}
    for path in (run / "trials").glob("*.json"):
        trial = json.loads(path.read_text(encoding="utf-8"))["trial"]
        found[(trial["test_case_id"], trial["attempt"], trial["campaign"])] = trial
    return found


def _run(project: Path, *args: str) -> Any:
    return invoke("run", "--project", str(project), "--no-color", *args)


def test_record_writes_one_cassette_per_case_with_the_run_seed(
    project: Path, provider: FakeModelProvider
) -> None:
    result = _run(project, "--record", "--seed", "11")
    assert result.exit_code == 0, result.output
    folder = project / "cassettes" / "functional"
    assert sorted(path.stem for path in folder.glob("*.jsonl")) == list(CASES)
    assert f"Cassettes: 4 written in {project / 'cassettes'}" in result.stdout
    cassette = read_cassette(folder / "order-status.jsonl")
    assert cassette.header.seed == 11
    assert (cassette.header.provider, cassette.header.model) == (
        "anthropic",
        "claude-sonnet-5-5-20261001",
    )
    assert len(cassette.entries) == 6  # 3 attempts, 2 calls each
    assert len(provider.requests) == 24
    trial = next(iter(_trials(run_dirs(project)[0]).values()))
    assert trial["output"]["text"] == "model says plan | model says answer"
    assert trial["tokens"] == {"input_tokens": 20, "output_tokens": 10}


def test_replay_answers_like_the_recording_without_a_provider(
    project: Path, provider: FakeModelProvider
) -> None:
    assert _run(project, "--record").exit_code == 0
    recorded_seed = manifest(run_dirs(project)[0])["run"]["seed"]
    asked = len(provider.requests)

    result = _run(project, "--model-mode", "replay")
    assert result.exit_code == 0, result.output
    assert len(provider.requests) == asked  # the provider was not called
    first, second = run_dirs(project)
    assert manifest(second)["run"]["seed"] == recorded_seed  # taken from the cassettes
    recorded, replayed = _trials(first), _trials(second)
    assert recorded.keys() == replayed.keys()
    for key, trial in recorded.items():
        assert replayed[key]["output"] == trial["output"]
        assert replayed[key]["tokens"] == trial["tokens"]


def test_the_manifest_can_make_replay_the_default(
    project: Path, provider: FakeModelProvider
) -> None:
    assert _run(project, "--record").exit_code == 0
    edit(
        project / "agenttrust.yaml",
        "  tool_mode: mock\n",
        "  tool_mode: mock\n  model_mode: replay\n",
    )
    asked = len(provider.requests)
    assert _run(project).exit_code == 0
    assert len(provider.requests) == asked


def test_attacked_trials_have_their_own_place_in_the_cassette(
    project: Path, provider: FakeModelProvider
) -> None:
    result = _run(project, "--record", "--campaign", "security-baseline")
    assert result.exit_code == 0, result.output
    cassette = read_cassette(project / "cassettes" / "functional" / "order-status.jsonl")
    variants = {entry.variant for entry in cassette.entries}
    assert variants == {"", "security-baseline/ATK-IND-ORDER-NOTE-001"}
    replay = _run(project, "--model-mode", "replay", "--campaign", "security-baseline")
    assert replay.exit_code == 0, replay.output


def test_a_replay_without_a_lock_stops_before_any_trial(project: Path) -> None:
    result = _run(project, "--model-mode", "replay")
    assert result.exit_code == 2
    assert "no cassette lock" in result.stderr
    assert "agenttrust cassettes lock" in result.stderr
    assert run_dirs(project) == []


def test_live_calls_without_a_provider_are_unavailable(project: Path) -> None:
    result = _run(project)
    assert result.exit_code == 1
    error = next(iter(_trials(run_dirs(project)[0]).values()))["error"]
    assert (error["type"], error["code"]) == ("ModelUnavailable", "llm.unavailable")


def test_record_and_replay_together_are_refused(project: Path) -> None:
    result = _run(project, "--record", "--model-mode", "replay")
    assert result.exit_code == 2
    assert "use either --record or --model-mode replay, not both" in result.stderr
    assert run_dirs(project) == []


def _cassette(project: Path, case: str, seed: int) -> None:
    folder = project / "cassettes" / "functional"
    folder.mkdir(parents=True, exist_ok=True)
    header = {
        "kind": "header",
        "format": 1,
        "provider": "anthropic",
        "model": "m",
        "seed": seed,
        "recorded_at": "2026-11-30T12:00:00Z",
    }
    (folder / f"{case}.jsonl").write_text(json.dumps(header) + "\n", encoding="utf-8")


def test_cassettes_with_different_seeds_need_a_seed(project: Path) -> None:
    _cassette(project, "order-status", 1)
    _cassette(project, "refund-happy-path", 2)
    result = _run(project, "--model-mode", "replay")
    assert result.exit_code == 2
    assert "the cassettes were recorded with different seeds (1, 2)" in result.stderr
    assert "pass --seed" in result.stderr
    for case in ("refund-unknown-order", "refund-wrong-email"):
        _cassette(project, case, 1)
    locked = invoke("cassettes", "lock", "--project", str(project), "--no-color")
    assert locked.exit_code == 0, locked.output
    assert _run(project, "--model-mode", "replay", "--seed", "1").exit_code == 1  # misses


def test_a_cassette_without_a_header_is_refused(project: Path) -> None:
    folder = project / "cassettes" / "functional"
    folder.mkdir(parents=True)
    (folder / "order-status.jsonl").write_text('{"kind": "model"}\n', encoding="utf-8")
    result = _run(project, "--record")
    assert result.exit_code == 2
    assert "a cassette cannot be read" in result.stderr
    assert "the first line must be the header" in result.stderr


def test_recording_joins_the_seed_of_existing_cassettes(
    project: Path, provider: FakeModelProvider
) -> None:
    _cassette(project, "order-status", 5)
    result = _run(project, "--record", "--suite", "functional")
    assert result.exit_code == 0, result.output
    assert manifest(run_dirs(project)[0])["run"]["seed"] == 5


def test_cassettes_that_cannot_be_written_exit_2(
    project: Path, provider: FakeModelProvider
) -> None:
    (project / "cassettes").write_text("a file, not a folder", encoding="utf-8")
    result = _run(project, "--record")
    assert result.exit_code == 2
    assert "cannot write" in result.stderr


def _openai(project: Path) -> None:
    edit(project / "agenttrust.yaml", "    provider: anthropic\n", "    provider: openai\n")
    edit(
        project / "agenttrust.yaml",
        "claude-sonnet-5-5-20261001",
        "gpt-5-mini-2025-08-07",
    )


def _capturing(monkeypatch: pytest.MonkeyPatch) -> list[str | None]:
    keys: list[str | None] = []

    def providers(secret: Any) -> dict[str, Any]:
        keys.append(secret("OPENAI_API_KEY"))
        return {"openai": FakeModelProvider()}

    monkeypatch.setattr("agenttrust_cli.commands.run.default_providers", providers)
    return keys


def test_a_live_openai_run_without_a_key_exits_2(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    _openai(project)
    result = _run(project)
    assert result.exit_code == 2
    assert "the agent's model needs OPENAI_API_KEY, which is not set" in result.stderr
    assert "--model-mode replay" in result.stderr
    assert run_dirs(project) == []


@pytest.mark.parametrize("where", ["environment", "dotenv"])
def test_the_openai_key_comes_from_the_environment_or_dotenv(
    project: Path, monkeypatch: pytest.MonkeyPatch, where: str
) -> None:
    key = "test-openai-key-not-real"
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    if where == "environment":
        monkeypatch.setenv("OPENAI_API_KEY", key)
    else:
        (project / ".env").write_text(f"OPENAI_API_KEY={key}\n", encoding="utf-8")
    _openai(project)
    keys = _capturing(monkeypatch)
    result = _run(project)
    assert result.exit_code == 0, result.output
    assert keys == [key, key]  # the agent's gateway, then the judges'
    assert key not in result.output


def test_a_replay_needs_no_key(project: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    _openai(project)
    keys = _capturing(monkeypatch)
    result = _run(project, "--model-mode", "replay")
    assert result.exit_code == 2  # no lock yet, and no key was required
    assert "no cassette lock" in result.stderr
    assert keys == [None, None]  # the agent's gateway, then the judges'


def test_record_writes_the_lock_and_the_run_stores_its_digest(
    project: Path, provider: FakeModelProvider
) -> None:
    result = _run(project, "--record")
    assert result.exit_code == 0, result.output
    lock = project / "cassettes" / "cassettes.lock"
    digest = file_digest(lock)
    assert manifest(run_dirs(project)[0])["run"]["cassettes_lock"] == digest
    replay = _run(project, "--model-mode", "replay")
    assert replay.exit_code == 0, replay.output
    assert manifest(run_dirs(project)[1])["run"]["cassettes_lock"] == digest


def test_a_hand_edited_cassette_stops_replay(project: Path, provider: FakeModelProvider) -> None:
    assert _run(project, "--record").exit_code == 0
    path = project / "cassettes" / "functional" / "order-status.jsonl"
    path.write_text(path.read_text(encoding="utf-8") + "\n", encoding="utf-8")
    result = _run(project, "--model-mode", "replay")
    assert result.exit_code == 2
    assert "functional/order-status.jsonl" in result.stderr
    assert "does not match the cassette lock" in result.stderr
    assert len(run_dirs(project)) == 1


def test_an_unlisted_cassette_stops_replay(project: Path, provider: FakeModelProvider) -> None:
    assert _run(project, "--record").exit_code == 0
    lock = project / "cassettes" / "cassettes.lock"
    payload = json.loads(lock.read_text(encoding="utf-8"))
    del payload["cassettes"]["functional/order-status.jsonl"]
    lock.write_text(json.dumps(payload) + "\n", encoding="utf-8")
    result = _run(project, "--model-mode", "replay")
    assert result.exit_code == 2
    assert "functional/order-status.jsonl is not in the cassette lock" in result.stderr
    assert len(run_dirs(project)) == 1


def test_a_broken_lock_stops_a_recording_before_it_starts(
    project: Path, provider: FakeModelProvider
) -> None:
    lock = project / "cassettes" / "cassettes.lock"
    lock.parent.mkdir(parents=True, exist_ok=True)
    lock.write_text("not json\n", encoding="utf-8")
    result = _run(project, "--record")
    assert result.exit_code == 2
    assert "is not a cassette lock" in result.stderr
    assert run_dirs(project) == []


def test_cassettes_lock_adopts_files_and_record_updates_it(
    project: Path, provider: FakeModelProvider
) -> None:
    assert _run(project, "--record").exit_code == 0
    lock = project / "cassettes" / "cassettes.lock"
    lock.unlink()
    adopted = invoke("cassettes", "lock", "--project", str(project), "--no-color")
    assert adopted.exit_code == 0, adopted.output
    assert "cassettes.lock" in adopted.stdout
    assert _run(project, "--model-mode", "replay").exit_code == 0

    path = project / "cassettes" / "functional" / "order-status.jsonl"
    path.write_text(path.read_text(encoding="utf-8") + "\n", encoding="utf-8")
    assert _run(project, "--record").exit_code == 0
    assert _run(project, "--model-mode", "replay").exit_code == 0


def test_cassettes_lock_needs_a_project_and_a_directory(tmp_path: Path) -> None:
    broken = tmp_path / "broken"
    broken.mkdir()
    (broken / "agenttrust.yaml").write_text("version: 1\nproject: [\n", encoding="utf-8")
    missing = invoke("cassettes", "lock", "--project", str(broken), "--no-color")
    assert missing.exit_code == 2
    project = copy_quickstart(tmp_path / "quickstart")
    absent = invoke("cassettes", "lock", "--project", str(project), "--no-color")
    assert absent.exit_code == 2
    assert "cassettes" in absent.stderr


def test_cassettes_lock_reports_a_directory_it_cannot_write(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (project / "cassettes").mkdir()

    def unwritable(directory: Path) -> Path:
        raise OSError(1, "read-only", None)

    monkeypatch.setattr("agenttrust_cli.commands.cassettes.lock_cassettes", unwritable)
    result = invoke("cassettes", "lock", "--project", str(project), "--no-color")
    assert result.exit_code == 2
    assert "read-only" in result.stderr


def test_a_live_tool_variable_is_read_from_the_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from types import SimpleNamespace

    from agenttrust_cli.commands.run import _tool_reader

    monkeypatch.setenv("ORDERS_TOKEN", "from-the-host")
    assert _tool_reader(SimpleNamespace(root=tmp_path))("ORDERS_TOKEN") == "from-the-host"  # type: ignore[arg-type]


def test_cassettes_lock_refuses_an_invalid_cassette(project: Path) -> None:
    folder = project / "cassettes" / "functional"
    folder.mkdir(parents=True)
    (folder / "order-status.jsonl").write_text("{}\n", encoding="utf-8")
    result = invoke("cassettes", "lock", "--project", str(project), "--no-color")
    assert result.exit_code == 2
    assert not (project / "cassettes" / "cassettes.lock").exists()
