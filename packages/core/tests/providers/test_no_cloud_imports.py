"""The core never imports a cloud SDK or Redis, not even lazily inside a function."""

from __future__ import annotations

import ast
import json
import subprocess
import sys
from pathlib import Path

import agenttrust_core

FORBIDDEN = ("boto3", "botocore", "aiobotocore", "google.cloud", "azure", "redis")
CORE_SRC = Path(agenttrust_core.__file__).resolve().parent


def _is_forbidden(module: str) -> bool:
    return any(module == name or module.startswith(name + ".") for name in FORBIDDEN)


def _imported_modules(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            modules.add(node.module)
            modules.update(f"{node.module}.{alias.name}" for alias in node.names)
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute | ast.Name)
            and getattr(node.func, "attr", getattr(node.func, "id", "")) == "import_module"
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)
        ):
            modules.add(node.args[0].value)
    return modules


def test_no_cloud_sdk_imports_in_source() -> None:
    sources = sorted(CORE_SRC.rglob("*.py"))
    assert len(sources) > 20
    offenders = {
        str(path.relative_to(CORE_SRC)): sorted(filter(_is_forbidden, _imported_modules(path)))
        for path in sources
    }
    assert {path: found for path, found in offenders.items() if found} == {}


def test_no_cloud_sdk_imports() -> None:
    """Importing every core module loads none of the forbidden packages."""
    script = f"""
import importlib, json, pkgutil, sys
import agenttrust_core
for module in pkgutil.walk_packages(agenttrust_core.__path__, "agenttrust_core."):
    importlib.import_module(module.name)
forbidden = {FORBIDDEN!r}
loaded = sorted(
    name for name in sys.modules
    if any(name == f or name.startswith(f + ".") for f in forbidden)
)
print(json.dumps({{"modules": len([m for m in sys.modules if m.startswith("agenttrust_core")]),
                  "loaded": loaded}}))
"""
    result = subprocess.run(
        [sys.executable, "-c", script], capture_output=True, text=True, check=True, timeout=60
    )
    report = json.loads(result.stdout)
    assert report["loaded"] == []
    assert report["modules"] > 20


def test_detector_sees_lazy_and_dynamic_imports(tmp_path: Path) -> None:
    sample = tmp_path / "sample.py"
    sample.write_text(
        "import os\n"
        "def f():\n"
        "    import boto3.session\n"
        "    from google.cloud import storage\n"
        "    importlib.import_module('redis')\n"
        "from . import sibling\n",
        encoding="utf-8",
    )
    found = sorted(filter(_is_forbidden, _imported_modules(sample)))
    assert found == ["boto3.session", "google.cloud", "google.cloud.storage", "redis"]
    assert not _is_forbidden("googleapis")
    assert not _is_forbidden("google.protobuf")
