"""High-entropy string detection for secrets that have no fixed format."""

import math
import re
from collections import Counter
from collections.abc import Iterator

from dlp_scanner.detectors.context import boosted_score, find_keywords
from dlp_scanner.models import DetectorMatch

_TOKEN = re.compile(r"[A-Za-z0-9+/_=-]{20,}")

CONTEXT_KEYWORDS = (
    "secret",
    "token",
    "key",
    "password",
    "passwd",
    "credential",
    "authorization",
    "bearer",
)


def shannon_entropy(value: str) -> float:
    """Shannon entropy in bits per character."""
    if not value:
        return 0.0
    n = len(value)
    return -sum((c / n) * math.log2(c / n) for c in Counter(value).values())


def _has_mixed_classes(value: str) -> bool:
    # Requiring upper + lower + digit drops identifiers, words and hex hashes
    # (hex tops out at 4.0 bits/char anyway), which are the main false positives.
    return (
        any(c.isupper() for c in value)
        and any(c.islower() for c in value)
        and any(c.isdigit() for c in value)
    )


class EntropyDetector:
    """Flags long random-looking tokens.

    Precision-first: the base score (0.45) sits below the engine's default
    minimum (0.5), so a token is only reported when a keyword such as
    "secret" or "authorization" appears nearby.
    """

    RULE_ID = "CRED_HIGH_ENTROPY"
    RULE_NAME = "High-entropy string"

    def __init__(
        self,
        threshold: float = 4.5,
        allowlist: frozenset[str] | None = None,
        base_score: float = 0.45,
        context_window: int = 60,
        context_boost: float = 0.2,
    ) -> None:
        self._threshold = threshold
        self._allowlist = allowlist or frozenset()
        self._base_score = base_score
        self._window = context_window
        self._boost = context_boost

    def detect(self, text: str) -> Iterator[DetectorMatch]:
        for m in _TOKEN.finditer(text):
            token = m.group()
            if token in self._allowlist or not _has_mixed_classes(token):
                continue
            if shannon_entropy(token) < self._threshold:
                continue
            found = find_keywords(
                text, m.start(), m.end(), CONTEXT_KEYWORDS, self._window
            )
            yield DetectorMatch(
                rule_id=self.RULE_ID,
                rule_name=self.RULE_NAME,
                start=m.start(),
                end=m.end(),
                matched_text=token,
                score=boosted_score(self._base_score, found, self._boost),
                context_keywords=found,
                compliance_frameworks=("SOC2",),
                severity="medium",
            )
