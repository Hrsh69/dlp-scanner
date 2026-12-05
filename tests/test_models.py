import re

import pytest

from dlp_scanner.models import DetectionRule, DetectorMatch


def make_rule(**kw):
    defaults = {
        "rule_id": "X",
        "rule_name": "x",
        "pattern": re.compile("x"),
        "base_score": 0.5,
    }
    return DetectionRule(**{**defaults, **kw})


def make_match(**kw):
    defaults = {
        "rule_id": "X",
        "rule_name": "x",
        "start": 0,
        "end": 1,
        "matched_text": "s",
        "score": 0.5,
    }
    return DetectorMatch(**{**defaults, **kw})


def test_models_are_hashable():
    assert hash(make_rule(context_keywords=("a",))) is not None
    assert hash(make_match(context_keywords=("a",))) is not None


def test_lists_are_coerced_to_tuples():
    rule = make_rule(context_keywords=["a", "b"], compliance_frameworks=["GDPR"])
    assert rule.context_keywords == ("a", "b")
    assert rule.compliance_frameworks == ("GDPR",)


@pytest.mark.parametrize("score", [-0.1, 1.1])
def test_score_must_be_between_0_and_1(score):
    with pytest.raises(ValueError):
        make_rule(base_score=score)
    with pytest.raises(ValueError):
        make_match(score=score)


def test_invalid_span_rejected():
    with pytest.raises(ValueError):
        make_match(start=5, end=2)


def test_matched_text_not_in_repr():
    assert "TOPSECRET" not in repr(make_match(matched_text="TOPSECRET"))


def test_severity_defaults_to_medium_and_is_validated():
    assert make_rule().severity == "medium"
    assert make_match().severity == "medium"
    with pytest.raises(ValueError):
        make_rule(severity="urgent")
    with pytest.raises(ValueError):
        make_match(severity="urgent")


def test_every_builtin_rule_has_a_valid_severity():
    from dlp_scanner.detectors.registry import all_rules
    from dlp_scanner.models import SEVERITIES

    assert all(r.severity in SEVERITIES for r in all_rules())
