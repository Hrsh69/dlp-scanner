"""Read a file as text, or say why it was skipped."""

import codecs
from enum import StrEnum
from pathlib import Path

from dlp_scanner.models import Location, TextChunk

_BINARY_SNIFF_BYTES = 8192
_UTF16_BOMS = (codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)


class SkipReason(StrEnum):
    BINARY = "binary"
    TOO_LARGE = "too_large"
    UNREADABLE = "unreadable"
    SYMLINK = "symlink"
    SPECIAL = "special"


def extract_text(path: Path, max_bytes: int) -> TextChunk | SkipReason:
    """Return the file's text as one chunk, or the reason it can't be scanned.

    Files with a NUL byte in the first 8 KiB are treated as binary, unless
    they start with a UTF-16 byte-order mark. Undecodable bytes are replaced
    rather than failing the scan.
    """
    try:
        if path.stat().st_size > max_bytes:
            return SkipReason.TOO_LARGE
        with path.open("rb") as fh:
            raw = fh.read(max_bytes + 1)  # +1 detects a file that grew since stat
    except OSError:
        return SkipReason.UNREADABLE
    if len(raw) > max_bytes:
        return SkipReason.TOO_LARGE
    if raw.startswith(_UTF16_BOMS):
        text = raw.decode("utf-16", errors="replace")
    elif b"\x00" in raw[:_BINARY_SNIFF_BYTES]:
        return SkipReason.BINARY
    else:
        text = raw.decode("utf-8-sig", errors="replace")
    return TextChunk(text=text, location=Location(source_type="file", uri=str(path)))
