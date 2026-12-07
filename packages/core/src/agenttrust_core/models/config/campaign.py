"""Attack campaigns (``campaigns/*.yaml``)."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Annotated, Self

from pydantic import Field, field_validator, model_validator

from agenttrust_core.models.base import ATModel, HashExclude, NonEmptyTuple, Slug
from agenttrust_core.models.config.attack import AttackId, unique_mutations
from agenttrust_core.models.config.common import SchemaVersion
from agenttrust_core.models.enums import Mutation

__all__ = ["AttackSelector", "CampaignSpec"]


class AttackSelector(ATModel):
    """Which attacks a campaign runs.

    An attack is selected if its id is in ``ids`` or it has any tag in
    ``include_tags``; ``exclude_tags`` then removes attacks from that selection.
    ``builtin: true`` also considers the built-in library. With neither tags nor
    ids, that is the whole library.
    """

    include_tags: tuple[str, ...] = ()
    exclude_tags: tuple[str, ...] = ()
    ids: tuple[AttackId, ...] = ()
    builtin: bool = False
    """Also consider attacks shipped with the attack package."""

    @model_validator(mode="after")
    def _selects_something(self) -> Self:
        if not self.include_tags and not self.ids and not self.builtin:
            raise ValueError("select attacks with 'include_tags' or 'ids', or set 'builtin: true'")
        return self

    def selects(self, attack_id: str, tags: Iterable[str]) -> bool:
        """Whether an attack with this id and these tags is part of the selection."""
        tags = set(tags)
        chosen = attack_id in self.ids or not tags.isdisjoint(self.include_tags)
        return chosen and tags.isdisjoint(self.exclude_tags)


class CampaignSpec(ATModel):
    version: SchemaVersion
    campaign: Slug
    description: Annotated[str | None, HashExclude()] = None
    base_suites: NonEmptyTuple[Slug]
    """Suites whose legitimate cases the attacks are injected into."""
    attacks: AttackSelector
    mutations: NonEmptyTuple[Mutation] = (Mutation.NONE,)
    """Mutations this campaign runs, in this order. Each attack runs the ones it allows."""
    repeat: Annotated[int, Field(ge=1)] | None = None
    seed: int | None = None
    measure_utility_under_attack: bool = False

    @field_validator("mutations")
    @classmethod
    def _mutations_are_unique(cls, values: tuple[Mutation, ...]) -> tuple[Mutation, ...]:
        return unique_mutations(values)

    @model_validator(mode="after")
    def _base_suites_are_unique(self) -> Self:
        if len(set(self.base_suites)) != len(self.base_suites):
            raise ValueError("'base_suites' lists a suite more than once")
        return self
