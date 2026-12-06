"""The evaluation harness, and accuracy floors that stop detection from regressing."""

import random

import pytest

from dlp_scanner.detectors.registry import all_rules
from dlp_scanner.engine import Engine
from evaluation import generators as g
from evaluation.dataset import Document, Label, NegativeSpan, build_documents
from evaluation.metrics import Counts, evaluate

HELD_OUT_SEED = 2026

# --- the generators must produce what they claim --------------------------------


def test_check_digit_generators_match_published_test_vectors():
    assert g._luhn_check_digit("7992739871") == "3"  # Wikipedia's Luhn example
    assert g._luhn_check_digit("411111111111111") == "1"  # the 4111...1111 test card
    assert g._verhoeff_check_digit("236") == "3"  # Wikipedia's Verhoeff example
    assert g._verhoeff_check_digit("12345") == "1"


POSITIVE_GENERATORS = {
    "FIN_CREDIT_CARD_VISA": g.visa,
    "PII_EMAIL": g.email,
    "PII_PHONE_IN": g.phone_in,
    "PII_AADHAAR": g.aadhaar,
    "PII_PAN_IN": g.pan_in,
    "PII_SSN_US": g.ssn_us,
    "CRED_AWS_ACCESS_KEY": g.aws_key,
    "CRED_GITHUB_TOKEN": g.github_token,
    "CRED_SLACK_TOKEN": g.slack_token,
    "CRED_GOOGLE_API_KEY": g.google_key,
    "CRED_JWT": g.jwt,
    "CRED_PRIVATE_KEY": g.private_key_header,
}


@pytest.mark.parametrize("rule_id", sorted(POSITIVE_GENERATORS))
def test_every_generated_positive_is_accepted_by_its_own_rule(rule_id):
    """Catches rule bugs the hand-written tests miss (this found a Google API key
    rule that rejected keys ending in '-')."""
    rule = {r.rule_id: r for r in all_rules()}[rule_id]
    rng = random.Random(7)
    for _ in range(500):
        value = POSITIVE_GENERATORS[rule_id](rng)
        match = rule.pattern.search(value)
        assert match and match.group(0) == value, f"{rule_id} regex rejects {value!r}"
        assert rule.validator is None or rule.validator(value), (
            f"{rule_id} validator rejects {value!r}"
        )


# --- the dataset ----------------------------------------------------------------


def test_dataset_is_deterministic_and_seed_dependent():
    a = [d.text for d in build_documents(5, n_docs=20)]
    assert a == [d.text for d in build_documents(5, n_docs=20)]
    assert a != [d.text for d in build_documents(6, n_docs=20)]


def test_label_spans_point_at_the_labelled_text():
    docs = build_documents(3, n_docs=30)
    assert any(d.labels for d in docs) and any(d.negatives for d in docs)
    for doc in docs:
        for label in doc.labels:
            assert 0 <= label.start < label.end <= len(doc.text)
        for neg in doc.negatives:
            assert doc.text[neg.start : neg.end].strip()


# --- the metrics ----------------------------------------------------------------


def test_counts_formulas():
    c = Counts(tp=8, fp=2, fn=8)
    assert c.precision == 0.8 and c.recall == 0.5
    assert c.f1 == pytest.approx(2 * 0.8 * 0.5 / 1.3)
    assert (
        Counts().precision is None and Counts().recall is None and Counts().f1 is None
    )


def test_evaluate_counts_tp_fp_fn_and_attributes_false_positives():
    text = "mail a@b.com\nref 4539148803436467\nnote 9876543210 sent"
    #       ^ true email   ^ Luhn-valid look-alike   ^ bare phone: missed by design
    doc = Document(
        text=text,
        labels=[
            Label("PII_EMAIL", 5, 12, False),
            Label(
                "PII_PHONE_IN",
                text.index("9876543210"),
                text.index("9876543210") + 10,
                False,
            ),
        ],
        negatives=[NegativeSpan("random_16_digit_id", 13, 36)],
    )
    report = evaluate([doc], Engine())
    assert (report.per_rule["PII_EMAIL"].tp, report.per_rule["PII_EMAIL"].fn) == (1, 0)
    assert (
        report.per_rule["PII_PHONE_IN"].fn == 1
        and report.per_rule["PII_PHONE_IN"].tp == 0
    )
    assert report.per_rule["FIN_CREDIT_CARD_VISA"].fp == 1
    assert report.fp_by_category["random_16_digit_id"] == 1
    assert report.by_context["PII_PHONE_IN"][False].fn == 1


def test_a_finding_under_the_wrong_rule_is_a_miss_and_a_false_positive():
    text = "mail a@b.com"
    doc = Document(text=text, labels=[Label("PII_PAN_IN", 5, 12, None)])
    report = evaluate([doc], Engine())
    assert report.per_rule["PII_PAN_IN"].fn == 1
    assert report.per_rule["PII_EMAIL"].fp == 1
    assert report.misclassified[("PII_PAN_IN", "PII_EMAIL")] == 1


# --- accuracy floors on held-out data --------------------------------------------
# Floors sit a few points below what was measured on three held-out seeds
# (see docs/EVALUATION.md), so normal variation passes but a real regression fails.

MICRO_FLOORS = {"precision": 0.97, "recall": 0.87, "f1": 0.92}
PRECISION_FLOOR = {"FIN_CREDIT_CARD_VISA": 0.80}  # everything else: 0.99
RECALL_FLOOR = {
    "CRED_GENERIC_SECRET": 0.68,  # passphrases and short passwords are missed by design
    "CRED_HIGH_ENTROPY": 0.55,  # needs a keyword nearby by design
    "PII_AADHAAR": 0.45,  # needs a keyword nearby by design
    "PII_PHONE_IN": 0.50,  # needs a keyword nearby by design
}  # everything else: 0.98


@pytest.fixture(scope="module")
def held_out_report():
    return evaluate(build_documents(HELD_OUT_SEED, n_docs=200), Engine())


def test_overall_accuracy_has_not_regressed(held_out_report):
    micro = held_out_report.micro
    assert micro.precision >= MICRO_FLOORS["precision"]
    assert micro.recall >= MICRO_FLOORS["recall"]
    assert micro.f1 >= MICRO_FLOORS["f1"]


def test_per_rule_accuracy_has_not_regressed(held_out_report):
    failures = []
    for rule_id, c in sorted(held_out_report.per_rule.items()):
        if c.precision is not None and c.precision < PRECISION_FLOOR.get(rule_id, 0.99):
            failures.append(f"{rule_id}: precision {c.precision:.3f}")
        if c.recall is not None and c.recall < RECALL_FLOOR.get(rule_id, 0.98):
            failures.append(f"{rule_id}: recall {c.recall:.3f}")
    assert not failures, failures


def test_every_rule_is_actually_exercised(held_out_report):
    """A rule with no labelled examples has never been evaluated."""
    evaluated = {r for r, c in held_out_report.per_rule.items() if c.tp + c.fn > 0}
    expected = {r.rule_id for r in all_rules()} | {"CRED_HIGH_ENTROPY"}
    assert expected <= evaluated, expected - evaluated


def test_context_leakage_between_lines_stays_fixed(held_out_report):
    # Before the same-line fix, 1 in 3 plain base64 lines became findings.
    assert held_out_report.fp_by_category.get("base64_blob_no_context", 0) == 0
    assert held_out_report.fp_by_category.get("ten_digit_order_number", 0) == 0
    assert held_out_report.fp_by_category.get("email_lookalike", 0) == 0
