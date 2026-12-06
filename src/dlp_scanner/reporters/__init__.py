"""Report formats. Every reporter prints masked values only."""

from dlp_scanner.models import ScanResult
from dlp_scanner.reporters import console, csv_report, json_report, sarif

FORMATS = ("console", "json", "csv", "sarif")


def render(
    fmt: str, result: ScanResult, *, max_findings: int = 200, color: bool = False
) -> str:
    """Render `result` in the named format.

    `max_findings` and `color` only affect the console format; the machine
    formats (json, csv, sarif) are always complete and uncoloured.
    """
    if fmt == "console":
        return console.render(result, max_findings=max_findings, color=color)
    if fmt == "json":
        return json_report.render(result)
    if fmt == "csv":
        return csv_report.render(result)
    if fmt == "sarif":
        return sarif.render(result)
    raise ValueError(f"unknown report format {fmt!r}; expected one of {FORMATS}")
