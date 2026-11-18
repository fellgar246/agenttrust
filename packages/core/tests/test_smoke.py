"""Smoke tests for the agenttrust-core skeleton."""

from __future__ import annotations

import inspect
import logging
import re

import pytest

import agenttrust_core
from agenttrust_core import errors
from agenttrust_core.logging import ROOT_LOGGER_NAME, get_logger

SEMVER = re.compile(r"^\d+\.\d+\.\d+(?:[-+.][0-9A-Za-z.-]+)?$")


def _error_classes() -> list[type[errors.AgentTrustError]]:
    return [
        obj
        for _, obj in inspect.getmembers(errors, inspect.isclass)
        if issubclass(obj, errors.AgentTrustError)
    ]


def test_version_is_semver() -> None:
    assert SEMVER.match(agenttrust_core.__version__)


def test_all_errors_exported_and_derive_from_base() -> None:
    classes = _error_classes()
    assert {cls.__name__ for cls in classes} == set(errors.__all__)


def test_error_codes_are_unique_and_stable_format() -> None:
    codes = [cls.code for cls in _error_classes()]
    assert len(codes) == len(set(codes))
    assert all(re.fullmatch(r"[a-z]+(\.[a-z_]+)+", code) for code in codes)


def test_config_validation_error_keeps_issues_without_echoing_them() -> None:
    issues = ["issue-a", "issue-b"]
    err = errors.ConfigValidationError(issues)
    assert err.issues == ("issue-a", "issue-b")
    assert "issue-a" not in str(err)
    assert "2 issue(s)" in str(err)


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("x", "agenttrust.x"),
        ("config.loader", "agenttrust.config.loader"),
        ("agenttrust.store", "agenttrust.store"),
        ("", "agenttrust"),
        ("agenttrust", "agenttrust"),
    ],
)
def test_get_logger_names(name: str, expected: str) -> None:
    assert get_logger(name).name == expected


def test_library_only_attaches_null_handler() -> None:
    handlers = logging.getLogger(ROOT_LOGGER_NAME).handlers
    assert handlers
    assert all(isinstance(h, logging.NullHandler) for h in handlers)
