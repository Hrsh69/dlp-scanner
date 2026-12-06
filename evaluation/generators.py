"""Seeded generators for sensitive values (positives) and look-alikes (hard negatives).

Every positive is generated to be a *valid* instance (correct checksum, correct
prefix) so a miss is a real miss. Hard negatives are the things that fool
scanners: IDs that are almost cards, hashes, UUIDs, placeholders and code.
"""

import base64
import json
import random
import string

from dlp_scanner.detectors.validators import _D, _P

ALNUM = string.ascii_letters + string.digits
UPPER_DIGITS = string.ascii_uppercase + string.digits
URLSAFE = ALNUM + "_-"
HEX = "0123456789abcdef"


def _s(rng: random.Random, n: int, alphabet: str = ALNUM) -> str:
    return "".join(rng.choice(alphabet) for _ in range(n))


def _digits(rng: random.Random, n: int) -> str:
    return "".join(rng.choice(string.digits) for _ in range(n))


def _group(value: str, size: int, sep: str) -> str:
    return sep.join(value[i : i + size] for i in range(0, len(value), size))


def _luhn_check_digit(body: str) -> str:
    total = 0
    for i, ch in enumerate(reversed(body)):
        n = int(ch)
        if (
            i % 2 == 0
        ):  # these digits sit in the doubled positions once the check digit is appended
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return str((10 - total % 10) % 10)


_INV = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)


def _verhoeff_check_digit(payload: str) -> str:
    c = 0
    for i, ch in enumerate(reversed(payload)):
        c = _D[c][_P[(i + 1) % 8][int(ch)]]
    return str(_INV[c])


# --- positives: each returns the exact value that should be found -----------------


def visa(rng: random.Random) -> str:
    body = "4" + _digits(rng, 14)
    card = body + _luhn_check_digit(body)
    return rng.choice([card, _group(card, 4, " "), _group(card, 4, "-")])


def email(rng: random.Random) -> str:
    first = rng.choice(
        ["rahul", "meera", "john", "priya", "alex", "sam", "nikhil", "ana"]
    )
    local = rng.choice(
        [
            first,
            f"{first}.{_s(rng, 5, string.ascii_lowercase)}",
            f"{first}{rng.randrange(100)}",
        ]
    ) + rng.choice(["", "", "+" + _s(rng, 4, string.ascii_lowercase)])
    domain = rng.choice(
        ["corp.in", "example.com", "mail.example.org", "uni.ac.in", "x-y.co.uk"]
    )
    return f"{local}@{domain}"


def phone_in(rng: random.Random) -> str:
    return (
        rng.choice(["", "", "+91 ", "+91-", "0"]) + rng.choice("6789") + _digits(rng, 9)
    )


def aadhaar(rng: random.Random) -> str:
    payload = rng.choice("23456789") + _digits(rng, 10)
    number = payload + _verhoeff_check_digit(payload)
    return rng.choice([number, _group(number, 4, " "), _group(number, 4, "-")])


def pan_in(rng: random.Random) -> str:
    letters = string.ascii_uppercase
    return (
        _s(rng, 3, letters) + rng.choice("ABCFGHLJPT") + rng.choice(letters)
        + _digits(rng, 4) + rng.choice(letters)
    )  # fmt: skip


def ssn_us(rng: random.Random) -> str:
    area = rng.choice([a for a in range(1, 900) if a != 666])
    return f"{area:03d}-{rng.randrange(1, 100):02d}-{rng.randrange(1, 10000):04d}"


def aws_key(rng: random.Random) -> str:
    return rng.choice(["AKIA", "ASIA"]) + _s(rng, 16, UPPER_DIGITS)


def github_token(rng: random.Random) -> str:
    return rng.choice(["ghp_", "gho_", "ghs_", "ghu_"]) + _s(rng, 36)


def slack_token(rng: random.Random) -> str:
    return f"xoxb-{_digits(rng, 11)}-{_digits(rng, 12)}-{_s(rng, 24)}"


def google_key(rng: random.Random) -> str:
    return "AIza" + _s(rng, 35, URLSAFE)


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def jwt(rng: random.Random) -> str:
    header = _b64url(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    payload = _b64url(
        json.dumps(
            {"sub": _digits(rng, 8), "iat": rng.randrange(10**9, 2 * 10**9)}
        ).encode()
    )
    signature = _b64url(bytes(rng.randrange(256) for _ in range(32)))
    return f"{header}.{payload}.{signature}"


def private_key_header(rng: random.Random) -> str:
    kind = rng.choice(["RSA ", "EC ", "OPENSSH ", "DSA ", ""])
    return f"-----BEGIN {kind}PRIVATE KEY-----"


def secret_value(rng: random.Random) -> tuple[str, str]:
    """A hard-coded secret value and its variant. Deliberately includes the shapes
    the rule is known to be weak on: short passwords and passphrases without digits."""
    kind = rng.random()
    if kind < 0.70:  # random mixed token, 12-24 chars
        return _s(rng, rng.randrange(12, 25)) + _digits(rng, 1), "random token"
    if kind < 0.85:  # passphrase without any digit
        words = "".join(
            rng.choice(["Correct", "Horse", "Battery", "Staple", "Orange", "River"])
            for _ in range(3)
        )
        return words, "passphrase, no digit"
    return rng.choice(["hunter2", "admin123", "pass1234", "qwerty9"]), "short password"


def opaque_token(rng: random.Random) -> str:
    """A random-looking credential with no fixed prefix (API signing secret, basic-auth
    blob, session token): 32-48 chars containing upper, lower and digits."""
    while True:
        value = _s(rng, rng.randrange(32, 49), ALNUM + "+/")
        if (
            any(c.isupper() for c in value)
            and any(c.islower() for c in value)
            and any(c.isdigit() for c in value)
        ):
            return value


SECRET_KEYS = (
    "password",
    "API_KEY",
    "client_secret",
    "DB_PASSWORD",
    "auth_token",
    "secret_key",
    "passwd",
)
SECRET_FORMATS = (
    '{k} = "{v}"',
    "{k}={v}",
    "{k}: {v}",
    "export {k}={v}",
    "'{k}': '{v}'",
    "{k} = '{v}'",
)
