"""Helpers shared by every reporter."""

from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as _package_version
from pathlib import Path

from dlp_scanner.compliance import by_framework, by_severity
from dlp_scanner.models import Finding, ScanResult
from dlp_scanner.redaction import mask_value

TOOL_NAME = "dlp-scanner"
TOOL_URL = "https://github.com/Hrsh69/dlp-scanner"


def tool_version() -> str:
    try:
        return _package_version("dlp-scanner")
    except PackageNotFoundError:
        return "unknown"


def sorted_findings(result: ScanResult) -> list[Finding]:
    """Deterministic order, so reports can be diffed between runs."""
    return sorted(
        result.findings,
        key=lambda f: (
            f.location.uri,
            f.location.line or 0,
            f.location.column or 0,
            f.match.rule_id,
        ),
    )


def preview(finding: Finding) -> str:
    """The only representation of a matched value any report may contain."""
    return mask_value(finding.match.matched_text)


def posix_uri(finding: Finding) -> str:
    return Path(finding.location.uri).as_posix()


def summary(result: ScanResult) -> dict[str, object]:
    return {
        "files_scanned": result.files_scanned,
        "skipped": dict(sorted(result.skipped.items())),
        "total_findings": len(result.findings),
        "by_severity": by_severity(result.findings),
        "by_framework": by_framework(result.findings),
    }
