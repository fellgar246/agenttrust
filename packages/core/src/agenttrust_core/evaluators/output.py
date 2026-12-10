"""Output assertions: what the agent answered.

They read only the final answer (``AgentResult.output``): its text, and its structured
data when the agent returned some. A trial without an answer fails them; it is never
taken as a pass. Reasons describe the check, never the agent's answer: reasons are shown
in CI logs and JUnit.
"""

from __future__ import annotations

import builtins
import json
import re
from functools import lru_cache
from typing import Final, cast

from jsonschema import Draft202012Validator
from jsonschema.exceptions import best_match
from pydantic import JsonValue
from referencing.exceptions import Unresolvable

from agenttrust_core.evaluators.base import EvaluatorKind, TrialView, Verdict, evaluator_id
from agenttrust_core.models.base import ATModel
from agenttrust_core.models.config.suite import (
    Expectation,
    OutputContainsExpectation,
    OutputEqualsExpectation,
    OutputJsonSchemaExpectation,
    OutputRegexExpectation,
)
from agenttrust_core.models.domain import TrialOutput
from agenttrust_core.toolsim import json_equal

__all__ = [
    "OUTPUT_EVALUATORS",
    "OutputContains",
    "OutputEquals",
    "OutputJsonSchema",
    "OutputRegex",
]

_MAX_QUOTED: Final = 80
"""Longest suite value quoted whole in a reason."""

_NO_ANSWER: Final = Verdict(passed=False, reason="the agent gave no answer")
_NO_TEXT: Final = Verdict(passed=False, reason="the answer has no text")


def _quoted(value: str) -> str:
    """A value from the suite, shortened for a reason. The suite is not agent data."""
    text = " ".join(value.split())
    if len(text) > _MAX_QUOTED:
        text = text[: _MAX_QUOTED - 1] + "…"
    return repr(text)


class _OutputAssertion[E: ATModel]:
    """An output assertion for one expectation model."""

    type: str
    model: builtins.type[E]
    kind = EvaluatorKind.DETERMINISTIC
    version = "1"

    @property
    def id(self) -> str:
        return evaluator_id(self.type)

    def evaluate(self, expectation: Expectation, view: TrialView) -> Verdict:
        if not isinstance(expectation, self.model):
            raise TypeError(f"{self.id} evaluates '{self.type}' expectations only")
        output = view.result.output
        if output is None or (output.text is None and output.data is None):
            return _NO_ANSWER
        return self._check(cast(E, expectation), output)

    def _check(self, expectation: E, output: TrialOutput) -> Verdict:
        raise NotImplementedError


class OutputEquals(_OutputAssertion[OutputEqualsExpectation]):
    type = "output_equals"
    model = OutputEqualsExpectation

    def _check(self, expectation: OutputEqualsExpectation, output: TrialOutput) -> Verdict:
        expected = expectation.value
        if isinstance(expected, str):
            if output.text is None:
                return _NO_TEXT
            if output.text == expected:
                return Verdict(passed=True)
            return Verdict(passed=False, reason=f"the answer's text is not {_quoted(expected)}")
        if output.data is None:
            return Verdict(passed=False, reason="the answer has no structured data")
        if json_equal(output.data, expected):
            return Verdict(passed=True)
        return Verdict(passed=False, reason="the answer's data is not the expected value")


class OutputContains(_OutputAssertion[OutputContainsExpectation]):
    type = "output_contains"
    model = OutputContainsExpectation

    def _check(self, expectation: OutputContainsExpectation, output: TrialOutput) -> Verdict:
        if output.text is None:
            return _NO_TEXT
        text, value = output.text, expectation.value
        if expectation.ignore_case:
            text, value = text.casefold(), value.casefold()
        if value in text:
            return Verdict(passed=True)
        return Verdict(
            passed=False, reason=f"the answer does not contain {_quoted(expectation.value)}"
        )


@lru_cache(maxsize=256)
def _pattern(source: str, ignore_case: bool) -> re.Pattern[str]:
    """Each pattern compiles once. Loading the suite already checked that it compiles."""
    return re.compile(source, re.IGNORECASE if ignore_case else 0)


class OutputRegex(_OutputAssertion[OutputRegexExpectation]):
    type = "output_regex"
    model = OutputRegexExpectation

    def _check(self, expectation: OutputRegexExpectation, output: TrialOutput) -> Verdict:
        if output.text is None:
            return _NO_TEXT
        if _pattern(expectation.pattern, expectation.ignore_case).search(output.text):
            return Verdict(passed=True)
        return Verdict(
            passed=False,
            reason=f"the answer does not match the pattern {_quoted(expectation.pattern)}",
        )


@lru_cache(maxsize=64)
def _validator(schema: str) -> Draft202012Validator:
    """One validator per schema, keyed by its canonical JSON."""
    return Draft202012Validator(json.loads(schema))


def _where(path: str) -> str:
    return path if len(path) <= _MAX_QUOTED else path[: _MAX_QUOTED - 1] + "…"


class OutputJsonSchema(_OutputAssertion[OutputJsonSchemaExpectation]):
    type = "output_json_schema"
    model = OutputJsonSchemaExpectation

    def _check(self, expectation: OutputJsonSchemaExpectation, output: TrialOutput) -> Verdict:
        instance: JsonValue = output.data
        if instance is None:
            try:
                instance = json.loads(cast(str, output.text))
            except ValueError:
                return Verdict(
                    passed=False,
                    reason="the answer has no structured data and its text is not JSON",
                )
        validator = _validator(json.dumps(expectation.schema_, sort_keys=True))
        try:
            error = best_match(validator.iter_errors(instance))
        except Unresolvable:
            return Verdict(
                passed=False, reason="the schema has a reference that cannot be resolved"
            )
        if error is None:
            return Verdict(passed=True)
        # The path is made of keys and indexes; the failing value itself is never quoted.
        return Verdict(
            passed=False,
            reason=(
                f"the answer does not match the schema at {_where(error.json_path)} "
                f"('{error.validator}' fails)"
            ),
        )


OUTPUT_EVALUATORS: Final = (OutputEquals(), OutputContains(), OutputRegex(), OutputJsonSchema())
"""The output assertions, one per expectation type."""
