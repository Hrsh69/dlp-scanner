"""Runs every detector over text and returns clean, non-overlapping results."""

from collections.abc import Collection

from dlp_scanner.detectors.entropy import EntropyDetector
from dlp_scanner.detectors.pattern import PatternDetector
from dlp_scanner.detectors.registry import all_rules
from dlp_scanner.models import DetectionRule, DetectorMatch
from dlp_scanner.scoring import severity_rank


def resolve_overlaps(matches: list[DetectorMatch]) -> list[DetectorMatch]:
    """Keep the best match per overlapping region.

    Preference: the more severe rule, then higher score, then longer span, then
    earlier start. Severity comes first so a specific rule (a hard-coded secret)
    is not displaced by the generic entropy detector merely because a nearby
    keyword gave the latter a slightly higher score.
    Result is sorted by position.
    """
    ranked = sorted(
        matches,
        key=lambda m: (
            -severity_rank(m.severity),
            -m.score,
            -(m.end - m.start),
            m.start,
        ),
    )
    kept: list[DetectorMatch] = []
    for m in ranked:
        if not any(m.start < k.end and k.start < m.end for k in kept):
            kept.append(m)
    return sorted(kept, key=lambda m: m.start)


class Engine:
    def __init__(
        self,
        *,
        rules: list[DetectionRule] | None = None,
        allowlist: frozenset[str] = frozenset(),
        min_score: float = 0.5,
        disabled_rules: Collection[str] = (),
        entropy: bool = True,
        context_window: int = 60,
        context_boost: float = 0.2,
    ) -> None:
        if not 0.0 <= min_score <= 1.0:
            raise ValueError(f"min_score must be between 0 and 1, got {min_score}")
        disabled = set(disabled_rules)
        use_entropy = entropy and EntropyDetector.RULE_ID not in disabled
        registry_disabled = disabled - {EntropyDetector.RULE_ID}
        if rules is None:
            rules = all_rules(registry_disabled)
        else:
            rules = [r for r in rules if r.rule_id not in registry_disabled]

        self._min_score = min_score
        self._pattern = PatternDetector(rules, allowlist, context_window, context_boost)
        self._entropy = (
            EntropyDetector(
                allowlist=allowlist,
                context_window=context_window,
                context_boost=context_boost,
            )
            if use_entropy
            else None
        )

    def analyze(self, text: str) -> list[DetectorMatch]:
        matches = list(self._pattern.detect(text))
        if self._entropy is not None:
            matches.extend(self._entropy.detect(text))
        return resolve_overlaps([m for m in matches if m.score >= self._min_score])
