import pytest

from dlp_scanner.detectors.entropy import EntropyDetector, shannon_entropy

TOKEN = "q8Zk3Lm9Xv2Bn7Tc4Ws1Yd6Hf5Jg0Pa"


def detect(text, **kw):
    return list(EntropyDetector(**kw).detect(text))


def test_entropy_values():
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaa") == 0.0
    assert shannon_entropy("abab") == pytest.approx(1.0)


def test_random_token_is_found_with_context():
    (m,) = detect(f"client secret {TOKEN}")
    assert m.rule_id == "CRED_HIGH_ENTROPY"
    assert m.score == pytest.approx(0.65)
    assert m.context_keywords == ("secret",)


def test_random_token_without_context_scores_below_default_threshold():
    (m,) = detect(f"build id {TOKEN}")
    assert m.score == pytest.approx(0.45)


@pytest.mark.parametrize(
    "text",
    [
        "a" * 30,
        "ThisIsAVeryLongCamelCaseIdentifierName",  # no digit
        "d41d8cd98f00b204e9800998ecf8427e",  # md5 hex
        "/usr/local/lib/python3/site-packages/foo",  # path, low entropy
        "short1Aa",
    ],
)
def test_non_secrets_are_ignored(text):
    assert detect(f"secret {text}") == []


def test_allowlist():
    assert detect(f"secret {TOKEN}", allowlist=frozenset({TOKEN})) == []
