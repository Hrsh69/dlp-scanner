"""Walk a path and scan every regular file with the engine."""

import os
import re
import stat
from bisect import bisect_right
from collections import Counter
from collections.abc import Callable, Iterator
from pathlib import Path

from dlp_scanner.config import DEFAULT_EXCLUDE_DIRS
from dlp_scanner.engine import Engine
from dlp_scanner.extractors.plaintext import SkipReason, extract_text
from dlp_scanner.models import Finding, Location, ScanResult
from dlp_scanner.scoring import effective_severity

_NEWLINE = re.compile(r"\n")


class FileScanner:
    """Scans a file, or a directory tree.

    Symlinks are never followed (a link could point outside the target), and
    only regular files are read (a FIFO or device could block forever).
    Traversal order is sorted so output is deterministic.
    """

    def __init__(
        self,
        engine: Engine,
        *,
        exclude_dirs: frozenset[str] = DEFAULT_EXCLUDE_DIRS,
        max_file_bytes: int = 10 * 1024 * 1024,
    ) -> None:
        self._engine = engine
        self._exclude_dirs = exclude_dirs
        self._max_bytes = max_file_bytes

    def scan(self, root: Path) -> ScanResult:
        result = ScanResult()
        skipped: Counter[str] = Counter()

        def on_walk_error(_: OSError) -> None:
            skipped[SkipReason.UNREADABLE] += 1

        explicit = not root.is_dir()  # a file named by the user, not found by walking
        paths = iter([root]) if explicit else self._walk(root, on_walk_error)
        for path in paths:
            outcome = self._scan_file(path, explicit=explicit)
            if isinstance(outcome, SkipReason):
                skipped[outcome] += 1
            else:
                result.files_scanned += 1
                result.findings.extend(outcome)
        result.skipped = dict(skipped)
        return result

    def _walk(self, root: Path, on_error: Callable[[OSError], None]) -> Iterator[Path]:
        for dirpath, dirnames, filenames in os.walk(root, onerror=on_error):
            dirnames[:] = sorted(d for d in dirnames if d not in self._exclude_dirs)
            for name in sorted(filenames):
                yield Path(dirpath) / name

    def _scan_file(self, path: Path, *, explicit: bool) -> list[Finding] | SkipReason:
        # Found-by-walking files: never follow symlinks. A file the user named
        # explicitly may be a symlink, but must still be a regular file
        # (reading a FIFO or device could block forever).
        try:
            mode = (path.stat() if explicit else path.lstat()).st_mode
        except OSError:
            return SkipReason.UNREADABLE
        if stat.S_ISLNK(mode):
            return SkipReason.SYMLINK
        if not stat.S_ISREG(mode):
            return SkipReason.SPECIAL
        chunk = extract_text(path, self._max_bytes)
        if isinstance(chunk, SkipReason):
            return chunk
        matches = self._engine.analyze(chunk.text)
        if not matches:
            return []
        # Line starts are only computed for files that actually have findings.
        line_starts = [0] + [m.end() for m in _NEWLINE.finditer(chunk.text)]
        findings = []
        for match in matches:
            line_idx = bisect_right(line_starts, match.start) - 1
            location = Location(
                source_type="file",
                uri=chunk.location.uri,
                line=line_idx + 1,
                column=match.start - line_starts[line_idx] + 1,
            )
            findings.append(Finding(match, location, effective_severity(match)))
        return findings
