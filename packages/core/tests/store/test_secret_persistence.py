"""No secret value reaches the result store, in clear or encoded.

The project resolves two secrets (one from the environment, one from ``.env``); a run is
stored with its configuration snapshot, a trial, a trace, a report and a log, written
the way the harness writes them: through a ``Redactor`` fed by the project's secrets.
Then every byte under ``.agenttrust/`` is searched for each secret.
"""

from __future__ import annotations

import base64
import io
import json
import logging
import secrets
from pathlib import Path
from urllib.parse import quote, quote_plus

import pytest
from project_files import MANIFEST
from store_records import make_manifest, make_trial

from agenttrust_core.config import LoadOptions, load_project_or_raise
from agenttrust_core.logging import RedactionFilter
from agenttrust_core.models.domain import RunManifest, TrialCounts, TrialOutput, TrialRecord
from agenttrust_core.redaction import REDACTED, Redactor
from agenttrust_core.store import (
    RunUpdate,
    config_snapshot,
    open_local_store,
    write_config_snapshot,
)

API_KEY = "sk-proj-AT-CANARY-" + secrets.token_hex(12)
DB_PASSWORD = 'p@ss/w+rd "AT-CANARY" ' + secrets.token_hex(6)

SECRET_MANIFEST = MANIFEST.replace(
    "    name: small-model\n",
    "    name: small-model\n"
    "    params:\n"
    "      api_key: ${OPENAI_API_KEY}\n"
    "      database_password: ${secret:DB_PASSWORD}\n",
)


def _encodings(value: str) -> dict[str, bytes]:
    raw = value.encode()
    return {
        "clear": raw,
        "base64": base64.b64encode(raw),
        "base64url": base64.urlsafe_b64encode(raw),
        "url": quote(value, safe="").encode(),
        "url-form": quote_plus(value).encode(),
        "json": json.dumps(value)[1:-1].encode(),
        "json-in-json": json.dumps(json.dumps(value)[1:-1])[1:-1].encode(),
    }


def _found(directory: Path) -> list[str]:
    hits = []
    for path in sorted(directory.rglob("*")):
        if path.is_file():
            data = path.read_bytes()
            for name, value in (("OPENAI_API_KEY", API_KEY), ("DB_PASSWORD", DB_PASSWORD)):
                for encoding, needle in _encodings(value).items():
                    if needle in data:
                        hits.append(f"{path.relative_to(directory)}: {name} ({encoding})")
    return hits


def _leaky_payloads() -> dict[str, bytes]:
    """What an agent run produces before redaction: the secrets in every form."""
    authorization = base64.b64encode(f"user:{API_KEY}".encode()).decode()
    span = {
        "traceId": "0af7651916cd43dd8448eb211c80319c",
        "name": "tool.call",
        "attributes": {
            "agenttrust.tool.args": json.dumps({"password": DB_PASSWORD}),
            "http.request.header.authorization": f"Basic {authorization}",
            "url.full": f"https://api.example.com/v1?key={quote(API_KEY, safe='')}",
        },
    }
    report = f"<a href='?k={quote_plus(DB_PASSWORD)}'>{API_KEY}</a>"
    return {
        "trace": (json.dumps(span) + "\n").encode(),
        "report": report.encode(),
    }


def test_sweep_finds_every_encoding(tmp_path: Path) -> None:
    for name, payload in _leaky_payloads().items():
        (tmp_path / name).write_bytes(payload)
    found = _found(tmp_path)
    assert "trace: DB_PASSWORD (json-in-json)" in found
    assert "report: OPENAI_API_KEY (clear)" in found
    assert "report: DB_PASSWORD (url-form)" in found
    (tmp_path / "b64").write_bytes(base64.b64encode(DB_PASSWORD.encode()))
    (tmp_path / "url").write_bytes(quote(DB_PASSWORD, safe="").encode())
    assert "b64: DB_PASSWORD (base64)" in _found(tmp_path)
    assert "url: DB_PASSWORD (url)" in _found(tmp_path)


def test_secret_env_value_absent_from_all_persisted_files(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    root = tmp_path / "project"
    root.mkdir()
    (root / "agenttrust.yaml").write_text(SECRET_MANIFEST, encoding="utf-8")
    (root / ".env").write_text(f"DB_PASSWORD='{DB_PASSWORD}'\n", encoding="utf-8")
    project = load_project_or_raise(root, LoadOptions(environ={"OPENAI_API_KEY": API_KEY}))
    assert set(project.secrets.values()) == {API_KEY, DB_PASSWORD}
    redactor = Redactor(project.secrets.values())

    store = open_local_store(root, environ={})
    manifest = RunManifest.model_validate(
        {**make_manifest().model_dump(), "config_snapshot": config_snapshot(project)}
    )
    run_id = manifest.run.id
    store.create_run(manifest)
    write_config_snapshot(store, run_id, project)

    payloads = _leaky_payloads()
    trial = make_trial(run_id)
    leaky = trial.trial.model_copy(update={"output": TrialOutput(text=f"used {API_KEY}")})
    record = TrialRecord.model_validate_json(
        redactor.redact(trial.model_copy(update={"trial": leaky}).model_dump_json())
    )
    store.write_trace(run_id, trial.trial.id, [redactor.redact_bytes(payloads["trace"])])
    store.write_trial(run_id, record)
    store.write_artifact(
        run_id, "reports/report.html", redactor.redact_bytes(payloads["report"]), "text/html"
    )

    log = io.StringIO()
    handler = logging.StreamHandler(log)
    handler.setFormatter(logging.Formatter("%(levelname)s %(message)s"))
    handler.addFilter(RedactionFilter(redactor))
    logger = logging.getLogger("agenttrust.harness.test")
    logger.addHandler(handler)
    try:
        logger.warning("retrying with key %s", API_KEY)
        try:
            raise ConnectionError(f"database refused {DB_PASSWORD}")
        except ConnectionError:
            logger.exception("trial failed")
    finally:
        logger.removeHandler(handler)
    store.write_artifact(run_id, "logs/run.log", log.getvalue().encode(), "text/plain")
    store.update_run(run_id, RunUpdate(counts=TrialCounts(total=1, passed=1)))

    store_dir = root / ".agenttrust"
    written = {p.relative_to(store_dir).as_posix() for p in store_dir.rglob("*") if p.is_file()}
    assert {
        f"runs/{run_id}/manifest.json",
        f"runs/{run_id}/config/agenttrust.yaml",
        f"runs/{run_id}/trials/{trial.trial.id}.json",
        f"runs/{run_id}/traces/{trial.trial.id}.jsonl",
        f"runs/{run_id}/reports/report.html",
        f"runs/{run_id}/logs/run.log",
    } <= written
    assert f"ConnectionError: database refused {REDACTED}" in log.getvalue()
    assert _found(store_dir) == []
    assert not (store_dir / "config" / ".env").exists()
    assert not any(path.endswith(".env") for path in written)
