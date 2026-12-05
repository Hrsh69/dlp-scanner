"""Collects the detection rules from every category module."""

from collections.abc import Collection

from dlp_scanner.detectors.rules import credentials, financial, health, pii
from dlp_scanner.models import DetectionRule

# health has no rules yet; a module without RULES is simply skipped.
_CATEGORY_MODULES = (financial, pii, credentials, health)


def all_rules(disabled: Collection[str] = ()) -> list[DetectionRule]:
    """Return every built-in rule except those whose rule_id is in `disabled`.

    Raises ValueError on duplicate rule IDs, or if `disabled` names a rule
    that doesn't exist (a typo in config should fail loudly, not silently
    leave a rule enabled).
    """
    disabled_ids = set(disabled)
    rules: list[DetectionRule] = []
    seen: set[str] = set()
    for module in _CATEGORY_MODULES:
        for rule in getattr(module, "RULES", []):
            if rule.rule_id in seen:
                raise ValueError(f"duplicate rule_id: {rule.rule_id}")
            seen.add(rule.rule_id)
            if rule.rule_id not in disabled_ids:
                rules.append(rule)
    unknown = disabled_ids - seen
    if unknown:
        raise ValueError(f"unknown rule_id(s) in disabled: {sorted(unknown)}")
    return rules
