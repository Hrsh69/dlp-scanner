from dlp_scanner.extractors.plaintext import SkipReason, extract_text

LIMIT = 1024


def test_reads_text_and_records_origin(tmp_path):
    p = tmp_path / "a.txt"
    p.write_text("hello\n", encoding="utf-8")
    chunk = extract_text(p, LIMIT)
    assert chunk.text == "hello\n"
    assert chunk.location.source_type == "file" and chunk.location.uri == str(p)


def test_binary_is_skipped(tmp_path):
    p = tmp_path / "a.bin"
    p.write_bytes(b"\x89PNG\r\n\x00\x00data")
    assert extract_text(p, LIMIT) is SkipReason.BINARY


def test_too_large_is_skipped_but_exact_limit_is_fine(tmp_path):
    p = tmp_path / "a.txt"
    p.write_bytes(b"a" * (LIMIT + 1))
    assert extract_text(p, LIMIT) is SkipReason.TOO_LARGE
    p.write_bytes(b"a" * LIMIT)
    assert extract_text(p, LIMIT).text == "a" * LIMIT


def test_missing_file_is_unreadable(tmp_path):
    assert extract_text(tmp_path / "nope", LIMIT) is SkipReason.UNREADABLE


def test_utf16_with_bom_is_decoded_not_treated_as_binary(tmp_path):
    p = tmp_path / "w.txt"
    p.write_bytes("mail a@b.com".encode("utf-16"))  # includes BOM
    assert extract_text(p, LIMIT).text == "mail a@b.com"


def test_utf8_bom_is_stripped(tmp_path):
    p = tmp_path / "b.txt"
    p.write_bytes(b"\xef\xbb\xbfhello")
    assert extract_text(p, LIMIT).text == "hello"


def test_undecodable_bytes_are_replaced_not_fatal(tmp_path):
    p = tmp_path / "l.txt"
    p.write_bytes(b"caf\xe9 a@b.com")
    chunk = extract_text(p, LIMIT)
    assert "a@b.com" in chunk.text
