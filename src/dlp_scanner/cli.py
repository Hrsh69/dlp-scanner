from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as _package_version

import typer

from dlp_scanner.commands.scan import scan_command

app = typer.Typer(help="DLP scanner")


@app.callback()
def main() -> None:
    """Scan files for sensitive data: PII, financial data and secrets."""


@app.command()
def version() -> None:
    """Print the version."""
    try:
        number = _package_version("dlp-scanner")
    except PackageNotFoundError:  # running from a source tree that isn't installed
        number = "unknown"
    typer.echo(f"dlp-scanner {number}")


app.command(name="scan")(scan_command)


if __name__ == "__main__":
    app()
