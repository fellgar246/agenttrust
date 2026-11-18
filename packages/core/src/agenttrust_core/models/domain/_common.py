"""Field types and helpers shared by the domain modules."""

from __future__ import annotations

from typing import Annotated

from pydantic import Field, StringConstraints

NonNegativeInt = Annotated[int, Field(ge=0)]
NonEmptyStr = Annotated[str, StringConstraints(min_length=1)]


def check_interval(low: float | None, high: float | None) -> None:
    if low is not None and high is not None and low > high:
        raise ValueError("ci_low must not be greater than ci_high")
