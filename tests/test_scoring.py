import pytest

from dlp_scanner.models import DetectorMatch
from dlp_scanner.scoring import effective_severity, severity_rank


def match(severity, score):
    return DetectorMatch("X", "x", 0, 1, "v", score, severity=severity)


def test_ranks_are_ordered():
    ranks = [severity_rank(s) for s in ("low", "medium", "high", "critical")]
    assert ranks == [0, 1, 2, 3]


def test_unknown_severity_raises():
    with pytest.raises(ValueError):
        severity_rank("urgent")


@pytest.mark.parametrize(
    ("severity", "score", "expected"),
    [
        ("critical", 0.95, "critical"),
        ("high", 0.6, "high"),  # boundary: 0.6 is not low-confidence
        ("high", 0.59, "medium"),
        ("critical", 0.3, "high"),
        ("low", 0.3, "low"),  # never below "low"
    ],
)
def test_effective_severity(severity, score, expected):
    assert effective_severity(match(severity, score)) == expected
