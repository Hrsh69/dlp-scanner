"""Rule tests. Fake secrets are assembled from parts so the source file itself
never contains a complete token (keeps GitHub push protection quiet)."""

import pytest

from dlp_scanner.detectors.pattern import PatternDetector
from dlp_scanner.detectors.registry import all_rules
from dlp_scanner.detectors.validators import _D, _P


def ids(text, allowlist=None):
    return {m.rule_id for m in PatternDetector(all_rules(), allowlist).detect(text)}


def aadhaar(payload="23456789012"):
    inv = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9]
    c = 0
    for i, ch in enumerate(reversed(payload)):
        c = _D[c][_P[(i + 1) % 8][int(ch)]]
    return payload + str(inv[c])


# --- PII ---------------------------------------------------------------


def test_email():
    assert "PII_EMAIL" in ids("reach me at first.last+tag@sub.example.co.in please")
    assert "PII_EMAIL" not in ids("not an email: @handle or user@")


def test_ssh_remote_is_not_an_email():
    assert "PII_EMAIL" not in ids("git remote add origin git@github.com:org/repo.git")
    assert "PII_EMAIL" in ids("mail gitlab@corp.in and git.admin@corp.in")


def test_aadhaar_requires_valid_checksum():
    good = aadhaar()
    assert "PII_AADHAAR" in ids(f"aadhaar {good}")
    spaced = f"{good[:4]} {good[4:8]} {good[8:]}"
    assert "PII_AADHAAR" in ids(f"Aadhaar: {spaced}")
    bad = good[:-1] + str((int(good[-1]) + 1) % 10)
    assert "PII_AADHAAR" not in ids(f"aadhaar {bad}")


def test_aadhaar_not_matched_inside_uuid():
    # The RFC example UUID's last segment is 12 digits and passes Verhoeff.
    assert "PII_AADHAAR" not in ids("id 123e4567-e89b-12d3-a456-426614174000")


def test_pan():
    assert "PII_PAN_IN" in ids("PAN ABCPE1234F")
    assert "PII_PAN_IN" not in ids("code ABCZE1234F")  # 4th letter invalid


def test_ssn():
    assert "PII_SSN_US" in ids("ssn 123-45-6789")
    assert "PII_SSN_US" not in ids("ssn 000-45-6789")
    assert "PII_SSN_US" not in ids("tracking 123-45-6789-1")


def test_phone_scores_low_without_context_and_higher_with():
    det = PatternDetector(all_rules())
    plain = [
        m for m in det.detect("order 9876543210 shipped") if m.rule_id == "PII_PHONE_IN"
    ]
    ctx = [m for m in det.detect("mobile: 9876543210") if m.rule_id == "PII_PHONE_IN"]
    assert plain[0].score == pytest.approx(0.4)
    assert ctx[0].score == pytest.approx(0.6)


# --- Credentials ---------------------------------------------------------


def test_aws_key():
    assert "CRED_AWS_ACCESS_KEY" in ids("key " + "AKIA" + "IOSFODNN7EXAMPLE")
    assert "CRED_AWS_ACCESS_KEY" not in ids("AKIA" + "SHORT")


def test_github_token():
    assert "CRED_GITHUB_TOKEN" in ids(
        "t=" + "ghp_" + "aB3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0eF3hJ6"
    )


def test_slack_token():
    assert "CRED_SLACK_TOKEN" in ids("xox" + "b-1234567890-abcdefghij")


def test_google_key():
    assert "CRED_GOOGLE_API_KEY" in ids("k=" + "AIza" + "S" * 35)


def test_google_key_may_end_with_a_dash():
    # Found by the evaluation: a trailing \b cannot match after "-".
    assert "CRED_GOOGLE_API_KEY" in ids("k=" + "AIza" + "S" * 34 + "-")
    assert "CRED_GOOGLE_API_KEY" in ids("k=" + "AIza" + "S" * 34 + "-" + " next")


def test_jwt():
    token = "eyJ" + "a" * 10 + "." + "eyJ" + "b" * 10 + "." + "c" * 10
    assert "CRED_JWT" in ids("Authorization: Bearer " + token)


def test_private_key_header():
    assert "CRED_PRIVATE_KEY" in ids("-----BEGIN " + "RSA PRIVATE KEY" + "-----")
    assert "CRED_PRIVATE_KEY" in ids("-----BEGIN " + "PRIVATE KEY" + "-----")


@pytest.mark.parametrize(
    "line",
    [
        'password = "Sup3rS3cretValue99"',
        "DB_PASSWORD=hunter2hunter2xx",
        "client_secret: abc123def456ghi",
        "api-key = 'k3y9876543210zz'",
        "refresh_token=Tok3nValue12345",
        # Quoted keys (JSON, Python dicts). Found by the evaluation: these were
        # missed 19 times out of 19.
        '"password": "Sup3rS3cretValue99"',
        "'client_secret': 'abc123def456ghi'",
        '  "api_key" : "k3y9876543210zz",',
    ],
)
def test_generic_secret_positive(line):
    assert "CRED_GENERIC_SECRET" in ids(line)


@pytest.mark.parametrize(
    "line",
    [
        "password = os.environ",
        "token = request_token_value",
        "password = changeme",
        "password: str = None",
        "tokenizer = BertTokenizer12345",
    ],
)
def test_generic_secret_negative(line):
    assert "CRED_GENERIC_SECRET" not in ids(line)


def test_generic_secret_reports_only_the_value():
    text = 'password = "Sup3rS3cretValue99"'
    m = next(
        m
        for m in PatternDetector(all_rules()).detect(text)
        if m.rule_id == "CRED_GENERIC_SECRET"
    )
    assert text[m.start : m.end] == "Sup3rS3cretValue99"


def test_aadhaar_needs_context_to_clear_the_default_threshold():
    from dlp_scanner.engine import Engine

    good = aadhaar()
    assert Engine().analyze(f"reference {good}") == []
    assert [m.rule_id for m in Engine().analyze(f"aadhaar {good}")] == ["PII_AADHAAR"]


def test_random_twelve_digit_ids_do_not_flood_findings():
    # ~10% of random 12-digit numbers pass Verhoeff; none may be reported
    # without context. (Regression: found by scanning a synthetic log.)
    import random

    from dlp_scanner.engine import Engine

    rng = random.Random(1)
    text = "\n".join(
        f"request id={rng.randrange(2 * 10**11, 10**12)} ok" for _ in range(5000)
    )
    assert Engine().analyze(text) == []
