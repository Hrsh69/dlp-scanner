"""Context-aware scoring: raise confidence when keywords appear near a match."""

import re
from functools import lru_cache


@lru_cache(maxsize=256)
def _keyword_regex(keywords: tuple[str, ...]) -> re.Pattern[str]:
    # Custom boundaries (not \b) so "cc" doesn't hit "account" but
    # "key" still hits "api_key".
    alternation = "|".join(
        re.escape(k) for k in sorted(keywords, key=len, reverse=True)
    )
    return re.compile(
        rf"(?<![A-Za-z0-9])(?:{alternation})(?![A-Za-z0-9])", re.IGNORECASE
    )


def find_keywords(
    text: str,
    start: int,
    end: int,
    keywords: tuple[str, ...],
    window: int = 60,
) -> tuple[str, ...]:
    """Return the keywords found within `window` chars either side of a match.

    The matched span itself is excluded, so a value like ``email@x.com``
    doesn't boost itself.
    """
    if not keywords:
        return ()
    regex = _keyword_regex(tuple(keywords))
    surrounding = (text[max(0, start - window) : start], text[end : end + window])
    seen = {m.group().lower() for part in surrounding for m in regex.finditer(part)}
    return tuple(k for k in keywords if k.lower() in seen)


def boosted_score(base: float, found: tuple[str, ...], boost: float = 0.2) -> float:
    """Return `base` raised by `boost` (capped at 1.0) if any keyword was found."""
    return min(1.0, base + boost) if found else base
