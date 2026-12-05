"""Core data models shared across the scanner."""

import re
from collections.abc import Callable
from dataclasses import dataclass, field


def _check_score(name: str, value: float) -> None:
    if not 0.0 <= value <= 1.0:
        raise ValueError(f"{name} must be between 0 and 1, got {value}")


@dataclass(frozen=True, slots=True)
class Location:
    """Where a piece of text came from."""

    source_type: str
    uri: str
    line: int | None = None
    column: int | None = None
    byte_offset: int | None = None
    table_name: str | None = None
    column_name: str | None = None
    sheet_name: str | None = None


@dataclass(frozen=True, slots=True)
class TextChunk:
    """Extracted text paired with its origin."""

    text: str
    location: Location


@dataclass(frozen=True, slots=True)
class DetectionRule:
    """A specification of what to look for.

    ``value_group`` selects which regex group holds the sensitive value
    (0 = whole match). Use it when the pattern needs surrounding context,
    e.g. ``password = (?P<value>...)``. Validators receive only that value.
    """

    rule_id: str
    rule_name: str
    pattern: re.Pattern[str]
    base_score: float
    context_keywords: tuple[str, ...] = ()
    validator: Callable[[str], bool] | None = None
    compliance_frameworks: tuple[str, ...] = ()
    value_group: int | str = 0

    def __post_init__(self) -> None:
        _check_score("base_score", self.base_score)
        # Accept lists from callers, but store tuples so rules are hashable.
        object.__setattr__(self, "context_keywords", tuple(self.context_keywords))
        object.__setattr__(
            self, "compliance_frameworks", tuple(self.compliance_frameworks)
        )


@dataclass(frozen=True, slots=True)
class DetectorMatch:
    """A result: what was found and where in the text.

    ``context_keywords`` holds the keywords actually found near the match
    (not the rule's full keyword list). ``matched_text`` is excluded from
    ``repr`` so raw sensitive values do not leak into logs or tracebacks.
    """

    rule_id: str
    rule_name: str
    start: int
    end: int
    matched_text: str = field(repr=False)
    score: float
    context_keywords: tuple[str, ...] = ()
    compliance_frameworks: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _check_score("score", self.score)
        if not 0 <= self.start <= self.end:
            raise ValueError(f"invalid span: start={self.start}, end={self.end}")
        object.__setattr__(self, "context_keywords", tuple(self.context_keywords))
        object.__setattr__(
            self, "compliance_frameworks", tuple(self.compliance_frameworks)
        )
