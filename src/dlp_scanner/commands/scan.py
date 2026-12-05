"""The ``dlp-scan scan`` command."""

from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer

from dlp_scanner.config import CONFIG_FILENAME, ConfigError, ScanSettings, load_settings
from dlp_scanner.engine import Engine
from dlp_scanner.models import SEVERITIES, Finding, ScanResult
from dlp_scanner.redaction import mask_value
from dlp_scanner.scanners.file_scanner import FileScanner
from dlp_scanner.scoring import severity_rank

EXIT_FINDINGS = 1
EXIT_USAGE = 2


class FailOn(StrEnum):
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"
    none = "none"


def _fail(message: str) -> typer.Exit:
    typer.echo(f"error: {message}", err=True)
    return typer.Exit(EXIT_USAGE)


def _render(result: ScanResult) -> None:
    findings = sorted(
        result.findings,
        key=lambda f: (f.location.uri, f.location.line or 0, f.location.column or 0),
    )
    for f in findings:
        loc = f.location
        typer.echo(
            f"[{f.severity.upper():8}] {loc.uri}:{loc.line}:{loc.column}  "
            f"{f.match.rule_name} ({f.match.rule_id})  "
            f"score={f.match.score:.2f}  {mask_value(f.match.matched_text)}"
        )
    skipped = ", ".join(f"{k}: {v}" for k, v in sorted(result.skipped.items()))
    typer.echo(
        f"\nScanned {result.files_scanned} file(s)"
        + (f"; skipped {sum(result.skipped.values())} ({skipped})" if skipped else "")
    )
    if not findings:
        typer.echo("No findings.")
        return
    counts = {s: sum(1 for f in findings if f.severity == s) for s in SEVERITIES}
    breakdown = ", ".join(f"{s} {counts[s]}" for s in reversed(SEVERITIES) if counts[s])
    typer.echo(f"{len(findings)} finding(s): {breakdown}")


def _should_fail(findings: list[Finding], fail_on: FailOn) -> bool:
    if fail_on is FailOn.none:
        return False
    threshold = severity_rank(fail_on.value)
    return any(severity_rank(f.severity) >= threshold for f in findings)


def scan_command(
    path: Annotated[
        Path,
        typer.Argument(exists=True, readable=True, help="File or directory to scan."),
    ],
    config: Annotated[
        Path | None,
        typer.Option(
            "--config",
            "-c",
            exists=True,
            dir_okay=False,
            help=f"Settings file. Default: ./{CONFIG_FILENAME} if present.",
        ),
    ] = None,
    min_score: Annotated[
        float | None,
        typer.Option(min=0.0, max=1.0, help="Minimum confidence (overrides config)."),
    ] = None,
    fail_on: Annotated[
        FailOn,
        typer.Option(help="Exit 1 if any finding is at/above this severity."),
    ] = FailOn.medium,
) -> None:
    """Scan a file or directory for sensitive data. Values are always masked."""
    # Config is read from the working directory only, never from the scanned
    # path: a config inside untrusted content could allowlist everything.
    if config is None and Path(CONFIG_FILENAME).is_file():
        config = Path(CONFIG_FILENAME)
    try:
        settings: ScanSettings = load_settings(config)
        if min_score is not None:
            settings = settings.model_copy(update={"min_score": min_score})
        engine = Engine(
            allowlist=settings.allowlist,
            min_score=settings.min_score,
            disabled_rules=settings.disabled_rules,
            entropy=settings.entropy,
        )
    except (ConfigError, ValueError) as exc:
        raise _fail(str(exc)) from exc

    scanner = FileScanner(
        engine,
        exclude_dirs=settings.effective_exclude_dirs,
        max_file_bytes=settings.max_file_bytes,
    )
    result = scanner.scan(path)
    _render(result)
    if _should_fail(result.findings, fail_on):
        raise typer.Exit(EXIT_FINDINGS)
