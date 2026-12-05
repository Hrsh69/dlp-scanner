from importlib.metadata import version

from typer.testing import CliRunner

from dlp_scanner.cli import app

runner = CliRunner()


def test_version_matches_package_metadata():
    result = runner.invoke(app, ["version"])
    assert result.exit_code == 0
    assert result.output.strip() == f"dlp-scanner {version('dlp-scanner')}"


def test_help_lists_commands():
    result = runner.invoke(app, ["--help"])
    assert "scan" in result.output and "version" in result.output
