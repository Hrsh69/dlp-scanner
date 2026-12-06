import time

import pytest

from dlp_scanner.engine import Engine, resolve_overlaps
from dlp_scanner.models import DetectorMatch

TOKEN = "q8Zk3Lm9Xv2Bn7Tc4Ws1Yd6Hf5Jg0Pa"
AWS = "AKIA" + "IOSFODNN7EXAMPLE"


def rule_ids(text, **kw):
    return [m.rule_id for m in Engine(**kw).analyze(text)]


def test_finds_multiple_kinds_in_order():
    text = f"mail a@b.com card 4111111111111111 key {AWS}"
    assert rule_ids(text) == [
        "PII_EMAIL",
        "FIN_CREDIT_CARD_VISA",
        "CRED_AWS_ACCESS_KEY",
    ]


def test_min_score_filters_weak_matches():
    assert "PII_PHONE_IN" not in rule_ids("order 9876543210 shipped")
    assert "PII_PHONE_IN" in rule_ids("mobile: 9876543210")
    assert "PII_PHONE_IN" in rule_ids("order 9876543210 shipped", min_score=0.4)


def test_overlap_keeps_highest_score():
    # generic-secret and AWS rules hit the same span; AWS (0.95) must win.
    assert rule_ids(f"aws_secret_key = {AWS}") == ["CRED_AWS_ACCESS_KEY"]


def test_entropy_needs_context_by_default():
    assert rule_ids(f"build id {TOKEN}") == []
    assert rule_ids(f"authorization: {TOKEN}") == ["CRED_HIGH_ENTROPY"]


def test_entropy_can_be_disabled():
    assert rule_ids(f"authorization: {TOKEN}", entropy=False) == []
    assert (
        rule_ids(f"authorization: {TOKEN}", disabled_rules={"CRED_HIGH_ENTROPY"}) == []
    )


def test_disabled_rules_and_unknown_ids():
    assert rule_ids("a@b.com", disabled_rules={"PII_EMAIL"}) == []
    with pytest.raises(ValueError):
        Engine(disabled_rules={"NOPE"})


def test_allowlist_flows_through():
    assert rule_ids("a@b.com", allowlist=frozenset({"a@b.com"})) == []


def test_invalid_min_score():
    with pytest.raises(ValueError):
        Engine(min_score=1.5)


def test_overlap_prefers_the_more_severe_rule_even_with_a_lower_score():
    entropy = DetectorMatch("E", "e", 0, 10, "x" * 10, 0.65, severity="medium")
    secret = DetectorMatch("S", "s", 0, 10, "x" * 10, 0.60, severity="high")
    assert [m.rule_id for m in resolve_overlaps([entropy, secret])] == ["S"]
    assert [m.rule_id for m in resolve_overlaps([secret, entropy])] == ["S"]


def test_resolve_overlaps_tie_breaks():
    a = DetectorMatch("A", "a", 0, 10, "x" * 10, 0.7)
    b = DetectorMatch("B", "b", 5, 20, "y" * 15, 0.7)  # same score, longer
    c = DetectorMatch("C", "c", 30, 35, "z" * 5, 0.5)
    assert [m.rule_id for m in resolve_overlaps([a, b, c])] == ["B", "C"]


def test_large_unbroken_input_is_fast():
    start = time.perf_counter()
    Engine().analyze("a" * 300_000)
    Engine().analyze("a1" * 150_000)
    Engine().analyze("a@" * 50_000)
    assert time.perf_counter() - start < 3.0
