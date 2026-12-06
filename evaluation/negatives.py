"""Hard negatives: text that looks sensitive but is not.

Each generator returns one line. Categories are kept separate so the report can
say *which kind* of look-alike causes false positives.
"""

import random
import string
import uuid
from collections.abc import Callable

from evaluation.generators import (
    ALNUM,
    HEX,
    _digits,
    _group,
    _luhn_check_digit,
    _s,
)

Negative = Callable[[random.Random], str]
NEUTRAL = ("order", "ref", "txn", "id", "item", "batch", "seq", "node")


def _w(rng: random.Random) -> str:
    return rng.choice(NEUTRAL)


def luhn_invalid_card(rng: random.Random) -> str:
    body = "4" + _digits(rng, 14)
    good = int(_luhn_check_digit(body))
    bad = (good + rng.randrange(1, 10)) % 10
    number = _group(body + str(bad), 4, rng.choice([" ", "-", ""]))
    return rng.choice([f"card: {number}", f"{_w(rng)} {number}"])


def random_16_digit_id(rng: random.Random) -> str:
    # ~10% of these pass Luhn by chance and are indistinguishable from a card.
    return f"{_w(rng)} {'4' + _digits(rng, 15)} shipped"


def random_12_digit_id(rng: random.Random) -> str:
    # ~10% of these pass the Aadhaar (Verhoeff) checksum by chance.
    return f"request {_w(rng)}={rng.choice('23456789') + _digits(rng, 11)} ok"


def epoch_timestamp(rng: random.Random) -> str:
    return f"ts={rng.randrange(1_600_000_000_000, 1_800_000_000_000)} level=info"


def ten_digit_order_number(rng: random.Random) -> str:
    return f"{_w(rng)} no {rng.choice('6789') + _digits(rng, 9)} dispatched"


def invalid_ssn(rng: random.Random) -> str:
    area = rng.choice(["000", "666", f"9{_digits(rng, 2)}"])
    return f"{_w(rng)} {area}-{_digits(rng, 2)}-{_digits(rng, 4)}"


def uuid_value(rng: random.Random) -> str:
    return f"{_w(rng)} {uuid.UUID(int=rng.getrandbits(128), version=4)}"


def uuid_numeric_tail(rng: random.Random) -> str:
    # The RFC example UUID ends in 12 digits; such tails resemble Aadhaar numbers.
    return f"id 123e4567-e89b-12d3-a456-{rng.choice('23456789') + _digits(rng, 11)}"


def git_sha(rng: random.Random) -> str:
    n = rng.choice([7, 12, 40])
    return f"commit {_s(rng, n, HEX)}"


def hex_digest(rng: random.Random) -> str:
    return (
        f"sha256 {_s(rng, 64, HEX)}"
        if rng.random() < 0.5
        else f"md5 {_s(rng, 32, HEX)}"
    )


def version_ip_date(rng: random.Random) -> str:
    return rng.choice(
        [
            f"version {rng.randrange(10)}.{rng.randrange(30)}.{rng.randrange(30)}",
            f"host 10.{rng.randrange(256)}.{rng.randrange(256)}.{rng.randrange(256)}",
            f"2026-{rng.randrange(1, 13):02d}-{rng.randrange(1, 28):02d}T10:11:12Z",
        ]
    )


def long_identifier(rng: random.Random) -> str:
    words = [
        "get",
        "user",
        "account",
        "balance",
        "for",
        "customer",
        "Process",
        "Payment",
        "Handler",
    ]
    name = "_".join(rng.choice(words).lower() for _ in range(5))
    camel = "".join(rng.choice(words).capitalize() for _ in range(5))
    return rng.choice([f"def {name}(self):", f"class {camel}Factory:"])


def base64_blob_no_context(rng: random.Random) -> str:
    return f"data:image/png;base64,{_s(rng, 64, ALNUM + '+/')}"


def file_path_or_url(rng: random.Random) -> str:
    return rng.choice(
        [
            "/usr/local/lib/python3.12/site-packages/some_package/module.py",
            f"https://example.com/items/{rng.randrange(10**6)}?page={rng.randrange(50)}",
        ]
    )


def placeholder_or_code_secret(rng: random.Random) -> str:
    return rng.choice(
        [
            "password = changeme",
            "api_key = YOUR_API_KEY_HERE",
            "token = xxxxxxxxxxxx",
            "secret = ''",
            "password: str = None",
            "api_key = None",
            "password = os.environ['DB_PASSWORD']",
            "token = request.headers.get('x-token')",
            "auth_token = get_token()",
            "client_secret = settings.CLIENT_SECRET",
            "password = getpass.getpass()",
        ]
    )


def email_lookalike(rng: random.Random) -> str:
    return rng.choice(
        [
            "connect to user@localhost",
            "thanks @username for the fix",
            "git remote add origin git@github.com:org/repo.git",
            "@app.route('/health')",
            "reply to foo@bar",
            "decorator @staticmethod",
        ]
    )


def prose_with_keywords(rng: random.Random) -> str:
    return rng.choice(
        [
            "Please enter your credit card number below",
            "Enter your Aadhaar number to continue",
            "We never share your email address",
            "Call our support team on the phone",
            "Your social security number is never stored",
            "Keep your password and API key private",
        ]
    )


def near_miss_secret(rng: random.Random) -> str:
    return rng.choice(
        [
            f"AKIA{_s(rng, 6, string.ascii_uppercase)}",
            f"ghp_{_s(rng, 10)}",
            "eyJhbGciOiJIUzI1NiJ9",
            "-----BEGIN CERTIFICATE-----",
            f"xoxb-{_digits(rng, 3)}",
        ]
    )


def plain_text(rng: random.Random) -> str:
    return rng.choice(
        [
            "The quick brown fox jumps over the lazy dog",
            "INFO server started in 42 ms",
            "for i in range(10): print(i)",
            "total: $1,234.56 (12 items)",
            "See section 4.2 for details",
        ]
    )


NEGATIVES: dict[str, Negative] = {
    "luhn_invalid_card": luhn_invalid_card,
    "random_16_digit_id": random_16_digit_id,
    "random_12_digit_id": random_12_digit_id,
    "epoch_timestamp": epoch_timestamp,
    "ten_digit_order_number": ten_digit_order_number,
    "invalid_ssn": invalid_ssn,
    "uuid": uuid_value,
    "uuid_numeric_tail": uuid_numeric_tail,
    "git_sha": git_sha,
    "hex_digest": hex_digest,
    "version_ip_date": version_ip_date,
    "long_identifier": long_identifier,
    "base64_blob_no_context": base64_blob_no_context,
    "file_path_or_url": file_path_or_url,
    "placeholder_or_code_secret": placeholder_or_code_secret,
    "email_lookalike": email_lookalike,
    "prose_with_keywords": prose_with_keywords,
    "near_miss_secret": near_miss_secret,
    "plain_text": plain_text,
}
