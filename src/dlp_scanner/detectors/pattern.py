"""Regex matching with checksum validation, allowlist filtering and context scoring."""

import re
from collections.abc import Iterator

from dlp_scanner.detectors.context import boosted_score, find_keywords
from dlp_scanner.models import DetectionRule, DetectorMatch

_NUMERIC = re.compile(r"[\d -]+")
_SEPARATORS = re.compile(r"[ -]")


def _normalise(value: str) -> str:
    return _SEPARATORS.sub("", value)


class PatternDetector:
    def __init__(
        self,
        rules: list[DetectionRule],
        allowlist: frozenset[str] | None = None,
        context_window: int = 60,
        context_boost: float = 0.2,
    ) -> None:
        self._rules = rules
        self._allowlist = allowlist or frozenset()
        # Numeric values (cards, IDs) are also compared ignoring spaces/dashes,
        # so "4111 1111 1111 1111" is suppressed by an allowlisted "4111111111111111".
        self._numeric_allowlist = frozenset(
            _normalise(a) for a in self._allowlist if _NUMERIC.fullmatch(a)
        )
        self._window = context_window
        self._boost = context_boost

    def _allowed(self, value: str) -> bool:
        if value in self._allowlist:
            return True
        return bool(_NUMERIC.fullmatch(value)) and (
            _normalise(value) in self._numeric_allowlist
        )

    def detect(self, text: str) -> Iterator[DetectorMatch]:
        for rule in self._rules:
            for m in rule.pattern.finditer(text):
                start, end = m.span(rule.value_group)
                if start == -1:  # optional group didn't participate
                    continue
                value = text[start:end]
                if self._allowed(value):
                    continue
                if rule.validator is not None and not rule.validator(value):
                    continue
                found = find_keywords(
                    text, start, end, rule.context_keywords, self._window
                )
                yield DetectorMatch(
                    rule_id=rule.rule_id,
                    rule_name=rule.rule_name,
                    start=start,
                    end=end,
                    matched_text=value,
                    score=boosted_score(rule.base_score, found, self._boost),
                    context_keywords=found,
                    compliance_frameworks=rule.compliance_frameworks,
                    severity=rule.severity,
                )
