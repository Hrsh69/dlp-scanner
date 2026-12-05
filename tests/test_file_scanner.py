import os

import pytest

from dlp_scanner.engine import Engine
from dlp_scanner.scanners.file_scanner import FileScanner

AWS = "AKIA" + "IOSFODNN7EXAMPLE"


def make_scanner(**kw):
    return FileScanner(Engine(), **kw)


def by_name(result):
    return {
        (f.location.uri.rsplit("/", 1)[-1], f.match.rule_id) for f in result.findings
    }


@pytest.fixture
def tree(tmp_path):
    root = tmp_path / "proj"
    (root / "sub").mkdir(parents=True)
    (root / "node_modules").mkdir()
    (root / "a.txt").write_text("hello\nmail: a@b.com\n")
    (root / "sub" / "b.env").write_text(f"x\n\nAWS_KEY={AWS}\n")
    (root / "node_modules" / "c.txt").write_text("c@d.org\n")
    (root / "bin.dat").write_bytes(b"\x00\x01a@b.com")
    return root


def test_scans_tree_and_reports_line_and_column(tree):
    result = make_scanner().scan(tree)
    assert by_name(result) == {("a.txt", "PII_EMAIL"), ("b.env", "CRED_AWS_ACCESS_KEY")}
    email = next(f for f in result.findings if f.match.rule_id == "PII_EMAIL")
    assert (email.location.line, email.location.column) == (2, 7)
    aws = next(f for f in result.findings if f.match.rule_id == "CRED_AWS_ACCESS_KEY")
    assert (aws.location.line, aws.location.column) == (3, 9)


def test_counts_scanned_and_skipped(tree):
    result = make_scanner().scan(tree)
    assert result.files_scanned == 2  # a.txt, sub/b.env
    assert result.skipped == {"binary": 1}  # node_modules was never entered


def test_excluded_dirs_are_not_scanned(tree):
    result = make_scanner(exclude_dirs=frozenset()).scan(tree)
    assert ("c.txt", "PII_EMAIL") in by_name(result)


def test_output_order_is_deterministic(tree):
    first = [f.location.uri for f in make_scanner().scan(tree).findings]
    second = [f.location.uri for f in make_scanner().scan(tree).findings]
    assert first == second == sorted(first)


def test_severity_is_attached(tree):
    sev = {f.match.rule_id: f.severity for f in make_scanner().scan(tree).findings}
    assert sev["CRED_AWS_ACCESS_KEY"] == "critical"
    assert sev["PII_EMAIL"] == "low"


def test_single_file_target(tree):
    result = make_scanner().scan(tree / "a.txt")
    assert result.files_scanned == 1 and len(result.findings) == 1


def test_crlf_line_numbers(tmp_path):
    p = tmp_path / "w.txt"
    p.write_bytes(b"a\r\nmail a@b.com\r\n")
    (f,) = make_scanner().scan(p).findings
    assert (f.location.line, f.location.column) == (2, 6)


def test_file_without_findings(tmp_path):
    (tmp_path / "ok.txt").write_text("nothing sensitive\n")
    result = make_scanner().scan(tmp_path)
    assert result.findings == [] and result.files_scanned == 1


def test_too_large_files_are_skipped(tmp_path):
    (tmp_path / "big.txt").write_text("a@b.com " * 100)
    result = make_scanner(max_file_bytes=100).scan(tmp_path)
    assert result.findings == [] and result.skipped == {"too_large": 1}


def test_symlinks_are_not_followed(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text(f"key {AWS}\n")
    root = tmp_path / "root"
    root.mkdir()
    (root / "real.txt").write_text("nothing\n")
    os.symlink(outside, root / "linkdir")  # directory link: never descended
    os.symlink(outside / "secret.txt", root / "linkfile.txt")  # file link: skipped
    os.symlink(root, root / "loop")  # cycle: must not hang
    result = make_scanner().scan(root)
    assert result.findings == []
    assert result.skipped.get("symlink") == 1
    assert result.files_scanned == 1


def test_explicitly_named_symlink_to_file_is_scanned(tmp_path):
    real = tmp_path / "real.txt"
    real.write_text("mail a@b.com\n")
    link = tmp_path / "link.txt"
    os.symlink(real, link)
    assert len(make_scanner().scan(link).findings) == 1


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs POSIX FIFOs")
def test_fifo_does_not_block(tmp_path):
    os.mkfifo(tmp_path / "pipe")
    (tmp_path / "ok.txt").write_text("hi\n")
    result = make_scanner().scan(tmp_path)  # would hang forever if the FIFO were opened
    assert result.skipped == {"special": 1}
    result = make_scanner().scan(tmp_path / "pipe")  # explicit FIFO argument too
    assert result.skipped == {"special": 1}


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores permissions")
def test_unreadable_file_and_dir_are_counted_not_fatal(tmp_path):
    locked_file = tmp_path / "locked.txt"
    locked_file.write_text("a@b.com")
    locked_file.chmod(0)
    locked_dir = tmp_path / "locked_dir"
    locked_dir.mkdir()
    (locked_dir / "x.txt").write_text("a@b.com")
    locked_dir.chmod(0)
    try:
        result = make_scanner().scan(tmp_path)
    finally:
        locked_file.chmod(0o644)
        locked_dir.chmod(0o755)
    assert result.findings == [] and result.skipped == {"unreadable": 2}
