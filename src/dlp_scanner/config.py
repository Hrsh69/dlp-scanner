"""Settings loaded from ``.dlp-scanner.yml`` (safe YAML, strictly validated)."""

from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, ValidationError
from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError

CONFIG_FILENAME = ".dlp-scanner.yml"

DEFAULT_EXCLUDE_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".idea",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".tox",
        "dist",
        "build",
    }
)


class ConfigError(Exception):
    """Raised for an unreadable or invalid configuration file."""


class ScanSettings(BaseModel):
    """All keys are optional. Unknown keys are an error, so a typo such as
    ``min_scroe`` fails loudly instead of silently using the default."""

    model_config = ConfigDict(extra="forbid", frozen=True, coerce_numbers_to_str=True)

    min_score: float = Field(default=0.5, ge=0.0, le=1.0)
    entropy: bool = True
    allowlist: frozenset[str] = frozenset()
    disabled_rules: frozenset[str] = frozenset()
    # Extra directory *names* to skip, added to DEFAULT_EXCLUDE_DIRS.
    exclude_dirs: frozenset[str] = frozenset()
    max_file_bytes: int = Field(default=10 * 1024 * 1024, gt=0)

    @property
    def effective_exclude_dirs(self) -> frozenset[str]:
        return DEFAULT_EXCLUDE_DIRS | self.exclude_dirs


def load_settings(path: Path | None) -> ScanSettings:
    """Load settings from `path`; ``None`` or an empty file gives the defaults."""
    if path is None:
        return ScanSettings()
    try:
        text = path.read_text(encoding="utf-8")
        data = YAML(typ="safe").load(text)
    except (OSError, UnicodeDecodeError, YAMLError) as exc:
        raise ConfigError(f"cannot read {path}: {exc}") from exc
    if data is None:
        return ScanSettings()
    if not isinstance(data, dict):
        raise ConfigError(f"{path}: top level must be a mapping of settings")
    try:
        return ScanSettings.model_validate(data)
    except ValidationError as exc:
        problems = "; ".join(
            f"{'.'.join(str(p) for p in e['loc']) or '(root)'}: {e['msg']}"
            for e in exc.errors()
        )
        raise ConfigError(f"{path}: {problems}") from exc
