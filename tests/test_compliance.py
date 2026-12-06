from conftest import make_finding

from dlp_scanner.compliance import FRAMEWORKS, by_framework, by_severity


def test_by_severity_orders_most_severe_first_and_omits_empty():
    findings = [
        make_finding(severity="low"),
        make_finding(severity="critical"),
        make_finding(severity="low"),
    ]
    assert list(by_severity(findings).items()) == [("critical", 1), ("low", 2)]
    assert by_severity([]) == {}


def test_by_framework_counts_each_tag_and_orders_by_frequency():
    findings = [
        make_finding(frameworks=("GDPR", "DPDP")),
        make_finding(frameworks=("GDPR",)),
        make_finding(frameworks=("PCI-DSS",)),
    ]
    assert list(by_framework(findings).items()) == [
        ("GDPR", 2),
        ("DPDP", 1),
        ("PCI-DSS", 1),
    ]


def test_every_framework_used_by_a_rule_is_described():
    from dlp_scanner.detectors.registry import all_rules

    used = {fw for rule in all_rules() for fw in rule.compliance_frameworks}
    assert used <= set(FRAMEWORKS), used - set(FRAMEWORKS)
