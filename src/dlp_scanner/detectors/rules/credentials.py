"""Credential and secret detection rules."""

import re

from dlp_scanner.detectors.validators import secret_value_ok
from dlp_scanner.models import DetectionRule

AWS_ACCESS_KEY = DetectionRule(
    rule_id="CRED_AWS_ACCESS_KEY",
    rule_name="AWS access key ID",
    pattern=re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    base_score=0.95,
    context_keywords=("aws", "access_key"),
    compliance_frameworks=("SOC2",),
    severity="critical",
)

GITHUB_TOKEN = DetectionRule(
    rule_id="CRED_GITHUB_TOKEN",
    rule_name="GitHub token",
    pattern=re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    base_score=0.95,
    compliance_frameworks=("SOC2",),
    severity="critical",
)

SLACK_TOKEN = DetectionRule(
    rule_id="CRED_SLACK_TOKEN",
    rule_name="Slack token",
    pattern=re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    base_score=0.9,
    compliance_frameworks=("SOC2",),
    severity="critical",
)

GOOGLE_API_KEY = DetectionRule(
    rule_id="CRED_GOOGLE_API_KEY",
    rule_name="Google API key",
    # (?!...) not \b: a key ending in "-" has no word boundary after it.
    pattern=re.compile(r"\bAIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])"),
    base_score=0.9,
    compliance_frameworks=("SOC2",),
    severity="high",
)

JWT = DetectionRule(
    rule_id="CRED_JWT",
    rule_name="JSON Web Token",
    pattern=re.compile(
        r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"
    ),
    base_score=0.85,
    context_keywords=("bearer", "authorization"),
    compliance_frameworks=("SOC2",),
    severity="high",
)

PRIVATE_KEY = DetectionRule(
    rule_id="CRED_PRIVATE_KEY",
    rule_name="Private key header",
    pattern=re.compile(
        r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY(?: BLOCK)?-----"
    ),
    base_score=0.99,
    compliance_frameworks=("SOC2",),
    severity="critical",
)

# Matches `password = "value"`, `client_secret: value`, `API_KEY=value`, and the
# quoted-key forms used by JSON and Python dicts: `"password": "value"`.
# Only the value (group "value") is reported, so redaction keeps the key name.
GENERIC_SECRET = DetectionRule(
    rule_id="CRED_GENERIC_SECRET",
    rule_name="Hardcoded secret assignment",
    pattern=re.compile(
        r"(?<![A-Za-z0-9])"
        r"(?:api[_-]?key|secret(?:[_-]?key)?|(?:access|auth|refresh)?[_-]?token"
        r"|passwd|password|pwd)"
        r"(?![A-Za-z0-9])['\"]?[ \t]*[:=][ \t]*['\"]?(?P<value>[A-Za-z0-9/+_\-]{8,})",
        re.IGNORECASE,
    ),
    base_score=0.6,
    validator=secret_value_ok,
    compliance_frameworks=("SOC2",),
    value_group="value",
    severity="high",
)

RULES: list[DetectionRule] = [
    AWS_ACCESS_KEY,
    GITHUB_TOKEN,
    SLACK_TOKEN,
    GOOGLE_API_KEY,
    JWT,
    PRIVATE_KEY,
    GENERIC_SECRET,
]
