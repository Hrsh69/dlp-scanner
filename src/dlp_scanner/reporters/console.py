"""Human-readable report for the terminal and CI logs."""

import re
from io import StringIO

from rich.console import Console
from rich.text import Text

from dlp_scanner.compliance import by_framework, by_severity
from dlp_scanner.models import ScanResult
from dlp_scanner.reporters._common import preview, sorted_findings

_STYLES = {
    "critical": "bold white on red",
    "high": "bold red",
    "medium": "yellow",
    "low": "cyan",
}

# File names come from the scanned tree and may contain terminal escape
# sequences or bidirectional overrides ("evil\u202egnp.exe" displays as
# "evilexe.png"). Neutralise both before printing.
_UNSAFE = re.compile(r"[\x00-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]")


def _clean(value: object) -> str:
    return _UNSAFE.sub("?", str(value))


def render(result: ScanResult, *, max_findings: int = 200, color: bool = False) -> str:
    """Render the report; `max_findings` of 0 means no limit."""
    buffer = StringIO()
    console = Console(
        file=buffer,
        force_terminal=color,
        color_system="standard" if color else None,
        no_color=not color,
        width=10_000,  # never wrap or truncate: paths must stay copy-pasteable
        highlight=False,
        emoji=False,
    )

    findings = sorted_findings(result)
    shown = findings if max_findings == 0 else findings[:max_findings]
    for f in shown:
        loc = f.location
        line = Text()
        line.append(f"[{f.severity.upper():8}]", style=_STYLES[f.severity])
        line.append(
            f" {_clean(loc.uri)}:{loc.line}:{loc.column}  "
            f"{_clean(f.match.rule_name)} ({f.match.rule_id})  "
            f"score={f.match.score:.2f}  {preview(f)}"
        )
        console.print(line, soft_wrap=True)
    hidden = len(findings) - len(shown)
    if hidden:
        console.print(
            f"... and {hidden} more finding(s) not shown "
            "(raise --max-findings, or use --format json)",
            soft_wrap=True,
        )

    skipped = ", ".join(f"{k}: {v}" for k, v in sorted(result.skipped.items()))
    console.print(
        f"\nScanned {result.files_scanned} file(s)"
        + (f"; skipped {sum(result.skipped.values())} ({skipped})" if skipped else ""),
        soft_wrap=True,
    )
    if not findings:
        console.print("No findings.")
    else:
        counts = ", ".join(f"{s} {n}" for s, n in by_severity(findings).items())
        console.print(f"{len(findings)} finding(s): {counts}", soft_wrap=True)
        frameworks = ", ".join(f"{k} {v}" for k, v in by_framework(findings).items())
        if frameworks:
            console.print(f"Compliance: {frameworks}", soft_wrap=True)
    return buffer.getvalue()
