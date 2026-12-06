import pytest

from dlp_scanner.engine import Engine
from dlp_scanner.models import DetectorMatch, Finding, Location
from dlp_scanner.scanners.file_scanner import FileScanner

AWS = "AKIA" + "IOSFODNN7EXAMPLE"  # assembled so this file holds no full key
CARD = "4539148803436467"


def make_finding(
    *,
    uri="a.txt",
    line=1,
    column=1,
    rule_id="PII_EMAIL",
    rule_name="Email address",
    severity="low",
    text="a@b.com",
    score=0.7,
    frameworks=("GDPR",),
) -> Finding:
    match = DetectorMatch(
        rule_id,
        rule_name,
        0,
        len(text),
        text,
        score,
        compliance_frameworks=frameworks,
    )
    return Finding(match, Location("file", uri, line, column), severity)


@pytest.fixture
def sample_result(tmp_path):
    """A real scan: one critical, one high and one low finding."""
    target = tmp_path / "target"
    target.mkdir()
    (target / "a.txt").write_text(f"credit card {CARD}\nmail a@b.com\nkey {AWS}\n")
    return FileScanner(Engine()).scan(target)
