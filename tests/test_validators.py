import pytest

from dlp_scanner.detectors.validators import (
    luhn_ok,
    secret_value_ok,
    ssn_ok,
    verhoeff_ok,
)


@pytest.mark.parametrize(
    "value",
    ["4539148803436467", "4539 1488 0343 6467", "4111-1111-1111-1111"],
)
def test_luhn_valid(value):
    assert luhn_ok(value) is True


@pytest.mark.parametrize(
    "value",
    ["4539148803436468", "1234567812345678", "", "7"],
)
def test_luhn_invalid(value):
    assert luhn_ok(value) is False


def test_luhn_rejects_identical_digits_and_bad_length():
    assert luhn_ok("0000000000000000") is False
    assert luhn_ok("00") is False
    assert luhn_ok("4" * 20) is False


def _verhoeff_check_digit(payload: str) -> str:
    from dlp_scanner.detectors.validators import _D, _P

    inv = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9]
    c = 0
    for i, ch in enumerate(reversed(payload)):
        c = _D[c][_P[(i + 1) % 8][int(ch)]]
    return str(inv[c])


def test_verhoeff():
    good = "23456789012" + _verhoeff_check_digit("23456789012")
    assert verhoeff_ok(good) is True
    assert verhoeff_ok(good[:4] + " " + good[4:8] + " " + good[8:]) is True
    bad = good[:-1] + str((int(good[-1]) + 1) % 10)
    assert verhoeff_ok(bad) is False
    assert verhoeff_ok("12345") is False


@pytest.mark.parametrize("value", ["123-45-6789", "078-05-1120"])
def test_ssn_valid(value):
    assert ssn_ok(value) is True


@pytest.mark.parametrize(
    "value",
    [
        "000-12-3456",
        "666-12-3456",
        "900-12-3456",
        "123-00-6789",
        "123-45-0000",
        "12-345-678",
    ],
)
def test_ssn_invalid(value):
    assert ssn_ok(value) is False


@pytest.mark.parametrize("value", ["Sup3rS3cretValue99", "hunter2hunter2xx"])
def test_secret_value_ok(value):
    assert secret_value_ok(value) is True


@pytest.mark.parametrize("value", ["request_token_value", "short1", "11111111"])
def test_secret_value_rejects_identifiers_and_filler(value):
    assert secret_value_ok(value) is False
