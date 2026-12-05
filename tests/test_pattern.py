from dlp_scanner.detectors.pattern import PatternDetector
import re

from dlp_scanner.detectors.rules.financial import RULES
from dlp_scanner.models import DetectionRule


def detect(text, allowlist=None):
    return list(PatternDetector(RULES, allowlist).detect(text))


def test_finds_valid_visa():
    matches = detect("card: 4539 1488 0343 6467 thanks")
    assert len(matches) == 1
    assert matches[0].rule_id == "FIN_CREDIT_CARD_VISA"
    assert matches[0].matched_text == "4539 1488 0343 6467"


def test_rejects_luhn_failure():
    assert detect("order id 4539148803436468") == []


def test_ignores_non_visa_prefix():
    assert detect("number 5539148803436467") == []


def test_allowlist_suppresses_match():
    text = "test card 4111111111111111"
    assert len(detect(text)) == 1
    assert detect(text, frozenset({"4111111111111111"})) == []


def test_match_offsets():
    text = "x 4111111111111111 y"
    m = detect(text)[0]
    assert text[m.start : m.end] == "4111111111111111"


def test_allowlist_ignores_spaces_and_dashes_for_numbers():
    allow = frozenset({"4111111111111111"})
    assert detect("x 4111 1111 1111 1111 y", allow) == []
    assert detect("x 4111-1111-1111-1111 y", allow) == []


def test_context_boosts_score_and_reports_found_keywords():
    with_ctx = detect("credit card 4111111111111111")[0]
    without = detect("number 4111111111111111")[0]
    assert with_ctx.score > without.score
    assert set(with_ctx.context_keywords) == {"card", "credit"}
    assert without.context_keywords == ()


def test_value_group_limits_span_and_validator_input():
    seen = []
    rule = DetectionRule(
        rule_id="T",
        rule_name="t",
        pattern=re.compile(r"pw=(?P<value>\w+)"),
        base_score=0.5,
        validator=lambda v: seen.append(v) or True,
        value_group="value",
    )
    text = "pw=abc123"
    m = next(PatternDetector([rule]).detect(text))
    assert text[m.start : m.end] == "abc123"
    assert seen == ["abc123"]
