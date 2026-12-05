"""Severity: what kind of data it is (rule severity), adjusted by confidence."""

from dlp_scanner.models import SEVERITIES, DetectorMatch

# Below this confidence a finding is reported one severity level lower.
LOW_CONFIDENCE = 0.6


def severity_rank(severity: str) -> int:
    """0 (low) .. 3 (critical). Raises ValueError for unknown names."""
    return SEVERITIES.index(severity)


def effective_severity(match: DetectorMatch) -> str:
    """Rule severity, lowered one level (never below "low") if confidence is low."""
    rank = severity_rank(match.severity)
    if match.score < LOW_CONFIDENCE:
        rank = max(0, rank - 1)
    return SEVERITIES[rank]
