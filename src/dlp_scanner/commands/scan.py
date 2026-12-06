"""The ``dlp-scan scan`` command."""

import os
import sys
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer

from dlp_scanner.config import CONFIG_FILENAME, ConfigError, ScanSettings, load_settings
from dlp_scanner.engine import Engine
from dlp_scanner.models import Finding
from dlp_scanner.reporters import render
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


class ReportFormat(StrEnum):
    console = "console"
    json = "json"
    csv = "csv"
    sarif = "sarif"


def _fail(message: str) -> typer.Exit:
    typer.echo(f"error: {message}", err=True)
    return typer.Exit(EXIT_USAGE)


def _should_fail(findings: list[Finding], fail_on: FailOn) -> bool:
    if fail_on is FailOn.none:
        return False
    threshold = severity_rank(fail_on.value)
    return any(severity_rank(f.severity) >= threshold for f in findings)


def _write_report(path: Path, text: str) -> None:
    """Write with mode 0600: a report maps out where sensitive data lives."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)


def _stdout_supports_color() -> bool:
    return sys.stdout.isatty() and "NO_COLOR" not in os.environ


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
    fmt: Annotated[
        ReportFormat,
        typer.Option("--format", "-f", help="Report format."),
    ] = ReportFormat.console,
    output: Annotated[
        Path | None,
        typer.Option(
            "--output",
            "-o",
            dir_okay=False,
            help="Write the report to this file (mode 0600) instead of stdout.",
        ),
    ] = None,
    max_findings: Annotated[
        int,
        typer.Option(
            min=0,
            help="Console format only: findings to print (0 = all). "
            "Summary counts always cover every finding.",
        ),
    ] = 200,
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

    if output is None:
        text = render(
            fmt.value, result, max_findings=max_findings, color=_stdout_supports_color()
        )
        typer.echo(text, nl=False)
    else:
        try:
            _write_report(output, render(fmt.value, result, max_findings=max_findings))
        except OSError as exc:
            raise _fail(
                f"cannot write report to {output}: {exc.strerror or exc}"
            ) from exc
        typer.echo(
            f"Report written to {output} ({len(result.findings)} finding(s))", err=True
        )

    if _should_fail(result.findings, fail_on):
        raise typer.Exit(EXIT_FINDINGS)
