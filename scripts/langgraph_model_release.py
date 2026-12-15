"""Prepare isolated projects for the LangGraph model comparison and judge refresh."""

from __future__ import annotations

import argparse
import shutil
from pathlib import Path
from typing import Any, Literal

from ruamel.yaml import YAML

Role = Literal["baseline", "candidate", "judge"]
_SOURCE = Path(__file__).resolve().parents[1] / "examples/langgraph-support"
# The sandbox serializes mock tool results into model messages. Preserve their
# mapping order so the historical request keys still match the recordings.
_YAML = YAML()


def _read(path: Path) -> dict[str, Any]:
    with path.open(encoding="utf-8") as source:
        document = _YAML.load(source)
    if not isinstance(document, dict):
        raise ValueError(f"expected a YAML mapping in {path}")
    return document


def _write(path: Path, document: dict[str, Any]) -> None:
    with path.open("w", encoding="utf-8") as output:
        _YAML.dump(document, output)


def prepare(
    source: Path,
    destination: Path,
    role: Role,
    *,
    model: Path | None = None,
    attempts: int = 3,
) -> None:
    """Copy a fresh project with the same prompt and case identities on both sides."""
    if destination.resolve().is_relative_to(source.resolve()):
        raise ValueError("the project copy must be outside the source directory")
    candidate = _read(model) if model is not None else None
    shutil.copytree(
        source,
        destination,
        symlinks=True,
        ignore=shutil.ignore_patterns(".env", ".env.*", ".agenttrust", ".git", "__pycache__"),
    )
    manifest_path = destination / "agenttrust.yaml"
    manifest = _read(manifest_path)
    manifest["agent"]["entrypoint"] = "support_agent.graph:build_graph_v1"
    defaults = manifest["defaults"]
    defaults["repeat"] = attempts
    defaults["cassettes"] = {
        "baseline": "cassettes/v1",
        "candidate": "cassettes/v3",
        "judge": "cassettes/judge-refresh",
    }[role]
    if role == "judge":
        profiles = _read(destination / "judge-refresh.yaml")
        manifest["agent"]["model"] = profiles["agent"]
        manifest["judges"]["default"] = profiles["judge"]
    else:
        if candidate is not None:
            manifest["agent"]["model"] = candidate
        suite_path = destination / "suites/functional.yaml"
        suite = _read(suite_path)
        for case in suite["cases"]:
            case["expectations"] = [
                item for item in case["expectations"] if item["type"] != "llm_judge"
            ]
        _write(suite_path, suite)
        manifest["gates"] = ["gates/model-release.yaml"]
    _write(manifest_path, manifest)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role", choices=("baseline", "candidate", "judge"))
    parser.add_argument("destination", type=Path, help="A new directory for the project copy.")
    parser.add_argument("--model", type=Path, help="Candidate model YAML.")
    parser.add_argument("--attempts", type=int, choices=(3, 5), default=3)
    args = parser.parse_args()
    if (args.role == "candidate") != (args.model is not None):
        parser.error("--model is required for the candidate and only applies to that role")
    prepare(_SOURCE, args.destination, args.role, model=args.model, attempts=args.attempts)


if __name__ == "__main__":
    main()
