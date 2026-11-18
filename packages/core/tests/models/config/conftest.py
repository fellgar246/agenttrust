from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from ruamel.yaml import YAML

REFERENCE = Path(__file__).resolve().parents[2] / "fixtures" / "reference"


def load_reference(name: str) -> Any:
    return YAML(typ="safe").load((REFERENCE / name).read_text(encoding="utf-8"))


@pytest.fixture
def manifest_data() -> dict[str, Any]:
    data: dict[str, Any] = load_reference("agenttrust.yaml")
    return data


@pytest.fixture
def suite_data() -> dict[str, Any]:
    data: dict[str, Any] = load_reference("suite_functional.yaml")
    return data
