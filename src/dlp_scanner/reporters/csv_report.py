"""CSV report, hardened against spreadsheet formula injection."""

import csv
import io

from dlp_scanner.models import ScanResult
from dlp_scanner.reporters._common import posix_uri, preview, sorted_findings

COLUMNS = (
    "file",
    "line",
    "column",
    "rule_id",
    "rule",
    "severity",
    "score",
    "preview",
    "compliance",
)

# Excel/Sheets/LibreOffice treat a cell starting with one of these as a formula.
# File names come from the scanned tree, i.e. potentially from an attacker.
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _cell(value: object) -> str:
    text = str(value)
    return "'" + text if text.startswith(_FORMULA_PREFIXES) else text


def render(result: ScanResult) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(COLUMNS)
    for f in sorted_findings(result):
        writer.writerow(
            _cell(v)
            for v in (
                posix_uri(f),
                f.location.line,
                f.location.column,
                f.match.rule_id,
                f.match.rule_name,
                f.severity,
                f"{f.match.score:.2f}",
                preview(f),
                ";".join(f.match.compliance_frameworks),
            )
        )
    return buffer.getvalue()
