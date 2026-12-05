import pytest

from dlp_scanner.config import (
    DEFAULT_EXCLUDE_DIRS,
    ConfigError,
    ScanSettings,
    load_settings,
)


def write(tmp_path, text):
    path = tmp_path / ".dlp-scanner.yml"
    path.write_text(text, encoding="utf-8")
    return path


def test_defaults_when_no_file():
    s = load_settings(None)
    assert s == ScanSettings()
    assert s.min_score == 0.5 and s.entropy is True


def test_empty_file_gives_defaults(tmp_path):
    assert load_settings(write(tmp_path, "")) == ScanSettings()
    assert load_settings(write(tmp_path, "# only a comment\n")) == ScanSettings()


def test_valid_file(tmp_path):
    s = load_settings(
        write(
            tmp_path,
            "min_score: 0.7\nentropy: false\n"
            "allowlist: [test@example.com]\n"
            "disabled_rules: [PII_PHONE_IN]\n"
            "exclude_dirs: [vendor]\n"
            "max_file_bytes: 2048\n",
        )
    )
    assert s.min_score == 0.7 and s.entropy is False and s.max_file_bytes == 2048
    assert s.allowlist == frozenset({"test@example.com"})
    assert s.disabled_rules == frozenset({"PII_PHONE_IN"})
    assert s.effective_exclude_dirs == DEFAULT_EXCLUDE_DIRS | {"vendor"}


def test_unquoted_numbers_in_allowlist_become_strings(tmp_path):
    s = load_settings(write(tmp_path, "allowlist: [4111111111111111]\n"))
    assert s.allowlist == frozenset({"4111111111111111"})


@pytest.mark.parametrize(
    ("text", "fragment"),
    [
        ("min_scroe: 0.3\n", "min_scroe"),  # typo in key
        ("min_score: 1.5\n", "min_score"),  # out of range
        ("min_score: high\n", "min_score"),
        ("entropy: maybe\n", "entropy"),
        ("max_file_bytes: 0\n", "max_file_bytes"),
        ("allowlist: not-a-list\n", "allowlist"),
    ],
)
def test_invalid_settings_name_the_problem(tmp_path, text, fragment):
    with pytest.raises(ConfigError, match=fragment):
        load_settings(write(tmp_path, text))


def test_top_level_must_be_a_mapping(tmp_path):
    with pytest.raises(ConfigError, match="mapping"):
        load_settings(write(tmp_path, "- a\n- b\n"))


def test_malformed_yaml(tmp_path):
    with pytest.raises(ConfigError):
        load_settings(write(tmp_path, "min_score: [unclosed\n"))


def test_missing_file(tmp_path):
    with pytest.raises(ConfigError, match="cannot read"):
        load_settings(tmp_path / "nope.yml")


def test_yaml_code_execution_tags_are_rejected(tmp_path):
    evil = "min_score: !!python/object/apply:os.system ['echo pwned']\n"
    with pytest.raises(ConfigError):
        load_settings(write(tmp_path, evil))


def test_settings_are_immutable():
    with pytest.raises(Exception):  # noqa: B017 (pydantic ValidationError)
        ScanSettings().min_score = 0.1  # type: ignore[misc]
