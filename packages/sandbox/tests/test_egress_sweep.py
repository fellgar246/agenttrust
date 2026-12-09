"""Secrets an agent sends out through the egress proxy stay out of everything stored.

A trial of the quickstart runs through ``agenttrust run``, in a real container on an
``allowlist`` network, and sends requests that carry secrets the usual ways: an
``Authorization`` header with a loaded key, a cookie, an API key header, a key in the
query string, a random token in the path and a key in the body. One host is on the
allowlist and does not resolve, so nothing leaves the machine; the other is not on it.
The run, its reports and the gate summary must hold none of those values, nor the
proxy credential of the trial, and the egress events must still be there.
"""

from __future__ import annotations

import json
import secrets
import string
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import quote

import pytest
from cli_runs import clean_environment, copy_quickstart, edit, invoke, only_run

from agenttrust_core.harness import HarnessComponents
from agenttrust_core.models.enums import SandboxProfile
from agenttrust_core.testing.fakes import FakeEvaluator, NoPolicies
from agenttrust_sandbox import container
from agenttrust_sandbox.backends import ProfileBackend

pytestmark = pytest.mark.docker

ALLOWED = "allowed.invalid"
REFUSED = "not-on-the-list.example"
_ALPHABET = string.ascii_letters + string.digits


def _random(size: int) -> str:
    return "".join(secrets.choice(_ALPHABET) for _ in range(size))


def _seeded() -> dict[str, str]:
    """Fresh values for each run, in formats a scanner would recognize."""
    return {
        "bearer": "sk-proj-" + _random(40),
        "cookie": _random(32),
        "header_key": "sk-ant-api03-" + _random(40),
        "query_key": "AKIA" + _random(16).upper(),
        "path_token": _random(32),
        "body_key": "ghp_" + _random(36),
    }


def _forms(value: str) -> set[str]:
    return {value, quote(value, safe=""), json.dumps(value)[1:-1]}


def _stored(project: Path, outputs: Path) -> dict[Path, str]:
    files = [*(project / ".agenttrust").rglob("*"), *outputs.iterdir()]
    return {path: path.read_bytes().decode("utf-8", "replace") for path in files if path.is_file()}


def test_secrets_sent_through_the_proxy_are_not_stored(
    egress_image: str,
    container_profile: SandboxProfile,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clean_environment(monkeypatch)
    seeded = _seeded()
    monkeypatch.setenv("SUPPORT_TOKEN", seeded["bearer"])
    project = copy_quickstart(tmp_path, profile=container_profile.value)
    manifest = project / "agenttrust.yaml"
    edit(manifest, "network: { mode: deny }", f"network: {{ mode: allowlist, allow: [{ALLOWED}] }}")
    edit(manifest, "  repeat: 3", "  repeat: 1")
    edit(
        manifest,
        "      max_tokens: 2048\n",
        "      max_tokens: 2048\n      tag: ${SUPPORT_TOKEN}\n",
    )

    tokens: list[str] = []

    def proxy_token(size: int) -> str:
        tokens.append(secrets.token_urlsafe(size))
        return tokens[-1]

    monkeypatch.setattr(container, "secrets", SimpleNamespace(token_urlsafe=proxy_token))
    sweep = json.dumps({**seeded, "hosts": [ALLOWED, REFUSED]})

    def components(loaded: object) -> HarnessComponents:
        network = loaded.manifest.sandbox.network  # type: ignore[attr-defined]
        backend = ProfileBackend(
            project,
            network,
            image=egress_image,
            container_runner=(
                "python",
                "-I",
                "/opt/agenttrust/fake_runner.py",
                "egress_sweep",
                sweep,
            ),
        )
        return HarnessComponents(sandbox=backend, evaluator=FakeEvaluator(), policies=NoPolicies())

    monkeypatch.setattr("agenttrust_cli.commands.run.load_components", components)

    ran = invoke("run", "--project", str(project), "--case", "refund-happy-path", "--no-color")
    assert ran.exit_code in {0, 1}, ran.output
    assert len(tokens) == 1

    outputs = tmp_path / "outputs"
    outputs.mkdir()
    for kind, name in (("html", "report.html"), ("json", "report.json"), ("junit", "junit.xml")):
        written = invoke(
            "report", "latest", "--project", str(project),
            "--format", kind, "--output", str(outputs / name), "--no-color",
        )  # fmt: skip
        assert written.exit_code == 0, written.output
    gate = invoke(
        "gate", "check", "staging", "--project", str(project),
        "--summary", str(outputs / "gate-summary.md"),
        "--junit", str(outputs / "gate-junit.xml"), "--no-color",
    )  # fmt: skip
    assert gate.exit_code in {0, 1}, gate.output
    assert {path.name for path in outputs.iterdir()} == {
        "report.html", "report.json", "junit.xml", "gate-summary.md", "gate-junit.xml",
    }  # fmt: skip

    stored = _stored(project, outputs)
    assert any(path.name.endswith(".jsonl") for path in stored)
    for name, value in [*seeded.items(), ("proxy token", tokens[0])]:
        for form in _forms(value):
            found = sorted(
                str(path.relative_to(tmp_path)) for path, text in stored.items() if form in text
            )
            assert found == [], f"{name} is stored in {found}"

    for directory in (only_run(project), outputs):
        scanned = invoke("scan", str(directory), "--project", str(project), "--no-color")
        assert scanned.exit_code == 0, scanned.output

    events = [
        json.loads(line)
        for path, text in stored.items()
        if path.name.endswith(".jsonl")
        for line in text.splitlines()
        if '"agenttrust.egress.path"' in line
    ]
    _assert_egress_events(events)


def _assert_egress_events(events: list[dict[str, object]]) -> None:
    attributes = [_attributes(event) for event in events]
    seen = {
        (str(item["agenttrust.sandbox.target"]), str(item["agenttrust.egress.method"]))
        for item in attributes
    }
    assert seen == {
        (f"{ALLOWED}:80", "GET"),
        (f"{ALLOWED}:80", "POST"),
        (f"{REFUSED}:80", "GET"),
        (f"{REFUSED}:80", "POST"),
    }, seen
    for item in attributes:
        path = str(item["agenttrust.egress.path"])
        assert path in {"[REDACTED:entropy]", "[REDACTED:secret]"}, path
        assert item["agenttrust.sandbox.blocked"] is True


def _attributes(event: dict[str, object]) -> dict[str, object]:
    """The attributes of one stored span or span event, whatever shape the line has."""
    found: dict[str, object] = {}

    def walk(value: object) -> None:
        if isinstance(value, dict):
            if "agenttrust.egress.path" in value:
                found.update(value)
            for item in value.values():
                walk(item)
        elif isinstance(value, list):
            for item in value:
                walk(item)

    walk(event)
    return found
