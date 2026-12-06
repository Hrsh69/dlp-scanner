"""Guards against documentation and CI config drifting away from the code."""

import re
from pathlib import Path

import pytest
from ruamel.yaml import YAML
from typer.main import get_command

from dlp_scanner.cli import app
from dlp_scanner.config import load_settings
from dlp_scanner.detectors.entropy import EntropyDetector
from dlp_scanner.detectors.registry import all_rules

ROOT = Path(__file__).resolve().parents[1]
README = (ROOT / "README.md").read_text(encoding="utf-8")


def test_readme_lists_every_detection_rule():
    rule_ids = [r.rule_id for r in all_rules()] + [EntropyDetector.RULE_ID]
    missing = [rid for rid in rule_ids if f"`{rid}`" not in README]
    assert not missing, f"rules missing from the README table: {missing}"


def test_readme_documents_every_scan_option():
    scan = get_command(app).commands["scan"]  # type: ignore[attr-defined]
    flags = {
        opt
        for p in scan.params
        for opt in getattr(p, "opts", [])
        if opt.startswith("--")
    }
    assert {"--format", "--output", "--fail-on", "--config", "--min-score"} <= flags
    missing = [f for f in sorted(flags) if f != "--help" and f"`{f}" not in README]
    assert not missing, f"options missing from the README: {missing}"


def test_readme_config_example_is_valid_configuration(tmp_path):
    block = re.search(r"## Configuration.*?```yaml\n(.*?)```", README, re.DOTALL)
    assert block, "README has no yaml example under Configuration"
    path = tmp_path / ".dlp-scanner.yml"
    path.write_text(block.group(1), encoding="utf-8")
    settings = load_settings(path)  # raises ConfigError if the example is wrong
    assert settings.disabled_rules == {"PII_PHONE_IN"}


def test_repository_config_is_valid():
    load_settings(ROOT / ".dlp-scanner.yml")


def test_ci_workflow_runs_the_quality_gates():
    workflow = YAML(typ="safe").load(ROOT / ".github" / "workflows" / "ci.yml")
    steps = " ".join(str(s.get("run", "")) for s in workflow["jobs"]["test"]["steps"])
    for command in (
        "ruff check",
        "ruff format --check",
        "mypy src",
        "pytest",
        "dlp-scan scan .",
    ):
        assert command in steps, f"CI does not run {command!r}"
    assert workflow["permissions"] == {"contents": "read"}  # least privilege
    assert "package" in workflow["jobs"]


@pytest.mark.parametrize("name", ["RELEASING.md", "EVALUATION.md"])
def test_linked_docs_exist(name):
    assert (ROOT / "docs" / name).is_file()
    assert f"docs/{name}" in README
