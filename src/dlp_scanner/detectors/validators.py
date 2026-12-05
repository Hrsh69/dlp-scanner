"""Checksum and sanity validators used to confirm regex candidates."""

# Verhoeff algorithm tables (used for Aadhaar numbers).
_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)


def _digits(value: str) -> list[int]:
    return [int(c) for c in value if c.isdigit()]


def luhn_ok(value: str) -> bool:
    """Return True if the digits in `value` pass the Luhn checksum.

    Also requires a plausible payment-card length (12-19 digits) and rejects
    all-identical digits such as ``0000000000000000``, which pass Luhn.
    """
    digits = _digits(value)
    if not 12 <= len(digits) <= 19 or len(set(digits)) == 1:
        return False
    total = 0
    for i, n in enumerate(reversed(digits)):
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def verhoeff_ok(value: str) -> bool:
    """Return True if `value` is a 12-digit number with a valid Verhoeff check digit."""
    digits = _digits(value)
    if len(digits) != 12:
        return False
    c = 0
    for i, n in enumerate(reversed(digits)):
        c = _D[c][_P[i % 8][n]]
    return c == 0


def ssn_ok(value: str) -> bool:
    """Return True if `value` follows US SSN issuance rules."""
    digits = "".join(str(d) for d in _digits(value))
    if len(digits) != 9:
        return False
    area, group, serial = digits[:3], digits[3:5], digits[5:]
    if area in ("000", "666") or area.startswith("9"):
        return False
    return group != "00" and serial != "0000"


def secret_value_ok(value: str) -> bool:
    """Heuristic for assigned secrets: filters out plain identifiers and filler."""
    if len(value) < 8 or len(set(value)) < 4:
        return False
    return any(c.isdigit() for c in value)
