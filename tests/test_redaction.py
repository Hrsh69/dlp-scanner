from dlp_scanner.engine import Engine
from dlp_scanner.redaction import mask_value, redact_text


def test_short_values_are_fully_masked():
    assert mask_value("") == ""
    assert mask_value("a@b.com") == "*******"
    assert mask_value("234567890124") == "*" * 12  # 12-digit id: nothing revealed


def test_long_values_reveal_only_last_four():
    card = "4539 1488 0343 6467"
    masked = mask_value(card)
    assert masked == "*" * 15 + "6467"
    assert len(masked) == len(card)
    assert "4539" not in masked


def test_redact_text_replaces_matches_with_rule_id():
    text = "mail a@b.com and again c@d.org."
    matches = Engine().analyze(text)
    assert redact_text(text, matches) == "mail [PII_EMAIL] and again [PII_EMAIL]."


def test_redact_text_without_matches_is_unchanged():
    assert redact_text("nothing here", []) == "nothing here"
