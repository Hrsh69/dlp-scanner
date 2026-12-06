"""Personally identifiable information detection rules."""

import re

from dlp_scanner.detectors.validators import ssn_ok, verhoeff_ok
from dlp_scanner.models import DetectionRule

# (?!git@) skips SSH remotes such as git@github.com:org/repo.git, which are not
# mailboxes. Lookbehind (instead of \b) so the engine only starts at the beginning of a
# run of local-part characters: linear time even on huge unbroken strings.
EMAIL = DetectionRule(
    rule_id="PII_EMAIL",
    rule_name="Email address",
    pattern=re.compile(
        r"(?<![A-Za-z0-9._%+-])(?!git@)[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b"
    ),
    base_score=0.7,
    context_keywords=("email", "e-mail", "mail", "contact"),
    compliance_frameworks=("GDPR", "DPDP", "CCPA"),
    severity="low",
)

# Weak on its own (any 10-digit number starting 6-9): only reported once
# context keywords lift it past the engine's minimum score.
PHONE_IN = DetectionRule(
    rule_id="PII_PHONE_IN",
    rule_name="Indian mobile number",
    pattern=re.compile(r"(?<!\d)(?:\+91[ -]?|0)?[6-9]\d{9}(?!\d)"),
    base_score=0.4,
    context_keywords=("phone", "mobile", "contact", "call", "whatsapp"),
    compliance_frameworks=("GDPR", "DPDP"),
    severity="low",
)

# A Verhoeff checksum alone is weak evidence: ~10% of ALL 12-digit numbers pass
# it, so request IDs and timestamps in logs would be flagged constantly. The
# base score is therefore below the default minimum (like phone numbers): an
# Aadhaar number is only reported when a keyword such as "aadhaar" is nearby.
AADHAAR = DetectionRule(
    rule_id="PII_AADHAAR",
    rule_name="Aadhaar number",
    # (?<![\w-]) / (?![\w-]): don't match inside longer dashed or alphanumeric
    # tokens such as UUID segments.
    pattern=re.compile(r"(?<![\w-])[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}(?![\w-])"),
    base_score=0.45,
    context_keywords=("aadhaar", "aadhar", "uidai", "unique identification"),
    validator=verhoeff_ok,
    compliance_frameworks=("DPDP",),
    severity="high",
)

PAN_IN = DetectionRule(
    rule_id="PII_PAN_IN",
    rule_name="Indian PAN",
    pattern=re.compile(r"\b[A-Z]{3}[ABCFGHLJPT][A-Z]\d{4}[A-Z]\b"),
    base_score=0.7,
    context_keywords=("pan", "income tax", "tax id"),
    compliance_frameworks=("DPDP",),
    severity="high",
)

SSN_US = DetectionRule(
    rule_id="PII_SSN_US",
    rule_name="US Social Security Number",
    pattern=re.compile(r"(?<![\d-])\d{3}-\d{2}-\d{4}(?![\d-])"),
    base_score=0.6,
    context_keywords=("ssn", "social security"),
    validator=ssn_ok,
    compliance_frameworks=("HIPAA", "CCPA"),
    severity="high",
)

RULES: list[DetectionRule] = [EMAIL, PHONE_IN, AADHAAR, PAN_IN, SSN_US]
