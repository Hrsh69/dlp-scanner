import pytest

from dlp_scanner.detectors.registry import all_rules


def test_loads_rules_from_every_populated_category():
    rule_ids = {r.rule_id for r in all_rules()}
    assert "FIN_CREDIT_CARD_VISA" in rule_ids
    assert "PII_EMAIL" in rule_ids
    assert "CRED_AWS_ACCESS_KEY" in rule_ids


def test_rule_ids_are_unique_and_prefixed():
    rules = all_rules()
    ids = [r.rule_id for r in rules]
    assert len(ids) == len(set(ids))
    assert all(i.split("_")[0] in {"FIN", "PII", "CRED", "HEALTH"} for i in ids)


def test_disabled_rules_are_excluded():
    assert "PII_EMAIL" not in {r.rule_id for r in all_rules(disabled={"PII_EMAIL"})}


def test_unknown_disabled_rule_raises():
    with pytest.raises(ValueError, match="PII_EMAILL"):
        all_rules(disabled={"PII_EMAILL"})
