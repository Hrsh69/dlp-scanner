"""Masking and redaction: reports must never print raw sensitive values."""

from dlp_scanner.models import DetectorMatch

# Reveal a suffix only when the value is long enough that the suffix is at
# most a quarter of it (e.g. last 4 of a 16-digit card, never of a short ID).
_REVEAL = 4
_MIN_LENGTH_TO_REVEAL = 16


def mask_value(value: str) -> str:
    """Mask a value with ``*``, optionally revealing the last 4 characters."""
    if len(value) >= _MIN_LENGTH_TO_REVEAL:
        return "*" * (len(value) - _REVEAL) + value[-_REVEAL:]
    return "*" * len(value)


def redact_text(text: str, matches: list[DetectorMatch]) -> str:
    """Replace each match in `text` with a ``[RULE_ID]`` placeholder.

    Matches must not overlap (``Engine.analyze`` guarantees this).
    """
    out = text
    for m in sorted(matches, key=lambda m: m.start, reverse=True):
        out = out[: m.start] + f"[{m.rule_id}]" + out[m.end :]
    return out
