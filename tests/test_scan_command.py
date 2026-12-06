import pytest
from typer.testing import CliRunner

from dlp_scanner.cli import app

runner = CliRunner()
AWS = "AKIA" + "IOSFODNN7EXAMPLE"
CARD = "4539148803436467"


@pytest.fixture(autouse=True)
def isolated_cwd(tmp_path, monkeypatch):
    """Run in an empty directory so no stray .dlp-scanner.yml is picked up."""
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.chdir(work)
    return work


@pytest.fixture
def target(tmp_path):
    d = tmp_path / "target"
    d.mkdir()
    (d / "a.txt").write_text(f"credit card {CARD}\nmail a@b.com\nkey {AWS}\n")
    return d


def run(*args):
    return runner.invoke(app, ["scan", *args])


def test_findings_are_listed_and_exit_code_is_1(target):
    result = run(str(target))
    assert result.exit_code == 1
    assert "[CRITICAL]" in result.output and "CRED_AWS_ACCESS_KEY" in result.output
    assert "a.txt:3:5" in result.output  # line 3, column 5
    assert "3 finding(s): critical 1, high 1, low 1" in result.output
    assert "Scanned 1 file(s)" in result.output


def test_raw_values_never_appear_in_output(target):
    out = run(str(target)).output
    assert CARD not in out and AWS not in out and "a@b.com" not in out
    assert "6467" in out  # last four of the card are revealed, nothing else


def test_clean_scan_exits_zero(tmp_path):
    (tmp_path / "ok.txt").write_text("nothing here\n")
    result = run(str(tmp_path / "ok.txt"))
    assert result.exit_code == 0 and "No findings." in result.output


def test_fail_on_threshold(tmp_path):
    only_low = tmp_path / "low.txt"
    only_low.write_text("mail a@b.com\n")
    assert run(str(only_low)).exit_code == 0  # low < default "medium"
    assert run(str(only_low), "--fail-on", "low").exit_code == 1
    only_high = tmp_path / "high.txt"
    only_high.write_text(f"credit card {CARD}\n")
    assert run(str(only_high), "--fail-on", "critical").exit_code == 0
    assert run(str(only_high), "--fail-on", "high").exit_code == 1


def test_fail_on_none_never_fails(target):
    result = run(str(target), "--fail-on", "none")
    assert result.exit_code == 0 and "finding(s)" in result.output


def test_min_score_option(target):
    result = run(str(target), "--min-score", "0.9")
    assert "CRED_AWS_ACCESS_KEY" in result.output  # scores 0.95
    assert "PII_EMAIL" not in result.output  # 0.9 > 0.7
    assert "FIN_CREDIT_CARD_VISA" not in result.output  # 0.8 with context


def test_min_score_out_of_range_is_a_usage_error(target):
    assert run(str(target), "--min-score", "1.5").exit_code == 2


def test_missing_path_is_a_usage_error(tmp_path):
    assert run(str(tmp_path / "nope")).exit_code == 2


def test_config_in_working_directory_is_applied(target, isolated_cwd):
    (isolated_cwd / ".dlp-scanner.yml").write_text(
        "allowlist: [a@b.com]\ndisabled_rules: [FIN_CREDIT_CARD_VISA]\n"
    )
    out = run(str(target)).output
    assert "PII_EMAIL" not in out and "FIN_CREDIT_CARD_VISA" not in out
    assert "CRED_AWS_ACCESS_KEY" in out


def test_explicit_config_option(target, tmp_path):
    cfg = tmp_path / "custom.yml"
    cfg.write_text("disabled_rules: [CRED_AWS_ACCESS_KEY]\n")
    assert "CRED_AWS_ACCESS_KEY" not in run(str(target), "--config", str(cfg)).output


def test_config_inside_the_scanned_directory_is_ignored(target):
    # An attacker-controlled folder must not be able to allowlist itself.
    (target / ".dlp-scanner.yml").write_text("disabled_rules: [CRED_AWS_ACCESS_KEY]\n")
    assert "CRED_AWS_ACCESS_KEY" in run(str(target)).output


def test_invalid_config_is_a_clear_error(target, tmp_path):
    cfg = tmp_path / "bad.yml"
    cfg.write_text("min_scroe: 0.3\n")
    result = run(str(target), "--config", str(cfg))
    assert result.exit_code == 2
    assert "error:" in result.output and "min_scroe" in result.output


def test_unknown_disabled_rule_is_a_clear_error(target, tmp_path):
    cfg = tmp_path / "bad.yml"
    cfg.write_text("disabled_rules: [PII_EMAILL]\n")
    result = run(str(target), "--config", str(cfg))
    assert result.exit_code == 2 and "PII_EMAILL" in result.output


def test_skipped_files_are_reported(tmp_path):
    (tmp_path / "bin.dat").write_bytes(b"\x00\x01\x02")
    (tmp_path / "ok.txt").write_text("fine\n")
    out = run(str(tmp_path)).output
    assert "Scanned 1 file(s); skipped 1 (binary: 1)" in out


# --- report formats and --output (Milestone 3) ----------------------------------


@pytest.mark.parametrize("fmt", ["console", "json", "csv", "sarif"])
def test_no_format_ever_prints_raw_values(target, fmt):
    out = run(str(target), "--format", fmt).stdout
    for raw in (CARD, AWS, "a@b.com"):
        assert raw not in out


def test_json_on_stdout_is_pure_json(target):
    import json

    result = run(str(target), "--format", "json")
    doc = json.loads(result.stdout)  # fails if any other text is mixed in
    assert doc["summary"]["total_findings"] == 3
    assert result.exit_code == 1  # exit codes still reflect severity


def test_sarif_and_csv_on_stdout(target):
    import json

    assert (
        json.loads(run(str(target), "--format", "sarif").stdout)["version"] == "2.1.0"
    )
    assert run(str(target), "-f", "csv").stdout.startswith("file,line,column,")


def test_unknown_format_is_a_usage_error(target):
    assert run(str(target), "--format", "xml").exit_code == 2


def test_output_file_is_written_with_private_permissions(target, tmp_path):
    import json
    import os
    import stat

    report = tmp_path / "report.json"
    result = run(str(target), "--format", "json", "--output", str(report))
    assert result.exit_code == 1
    assert json.loads(report.read_text())["summary"]["total_findings"] == 3
    assert stat.S_IMODE(os.stat(report).st_mode) == 0o600
    assert "Report written to" in result.stderr and result.stdout == ""


def test_output_overwrites_and_console_file_has_no_ansi(target, tmp_path):
    report = tmp_path / "out.txt"
    report.write_text("stale content " * 1000)
    run(str(target), "--output", str(report))
    text = report.read_text()
    assert "stale" not in text and "\x1b" not in text
    assert "3 finding(s)" in text


def test_output_to_missing_directory_is_a_clear_error(target, tmp_path):
    result = run(str(target), "--output", str(tmp_path / "no_such_dir" / "r.json"))
    assert result.exit_code == 2
    assert "cannot write report" in result.stderr


def test_max_findings_limits_console_output_only(target):
    out = run(str(target), "--max-findings", "1").stdout
    assert out.count("[") == 1 and "... and 2 more finding(s) not shown" in out
    assert "3 finding(s)" in out
    import json

    doc = json.loads(run(str(target), "--format", "json", "--max-findings", "1").stdout)
    assert len(doc["findings"]) == 3  # machine formats are never truncated
