import csv
import io
import json

import pytest
from conftest import AWS, CARD, make_finding

from dlp_scanner.models import ScanResult
from dlp_scanner.reporters import FORMATS, render

RAW_VALUES = (CARD, AWS, "a@b.com")


def result_of(*findings, files=1, skipped=None):
    return ScanResult(list(findings), files, skipped or {})


# --- every format ---------------------------------------------------------------


@pytest.mark.parametrize("fmt", FORMATS)
def test_raw_values_never_appear_in_any_format(sample_result, fmt):
    text = render(fmt, sample_result)
    assert text.strip()
    for raw in RAW_VALUES:
        assert raw not in text, f"{raw!r} leaked into the {fmt} report"


@pytest.mark.parametrize("fmt", FORMATS)
def test_reports_are_deterministic(sample_result, fmt):
    assert render(fmt, sample_result) == render(fmt, sample_result)


@pytest.mark.parametrize("fmt", FORMATS)
def test_empty_result_is_valid(fmt):
    assert render(fmt, ScanResult(files_scanned=3))


def test_unknown_format_is_rejected():
    with pytest.raises(ValueError, match="unknown report format"):
        render("xml", ScanResult())


# --- JSON -----------------------------------------------------------------------


def test_json_structure_and_summary(sample_result):
    doc = json.loads(render("json", sample_result))
    assert doc["tool"]["name"] == "dlp-scanner"
    assert doc["summary"]["total_findings"] == 3 == len(doc["findings"])
    assert doc["summary"]["by_severity"] == {"critical": 1, "high": 1, "low": 1}
    assert doc["summary"]["files_scanned"] == 1
    first = doc["findings"][0]
    assert set(first) == {
        "rule_id", "rule", "severity", "score", "file", "line", "column",
        "preview", "context_keywords", "compliance",
    }  # fmt: skip
    assert first["line"] == 1 and first["file"].endswith("a.txt")


def test_json_reports_skipped_files():
    doc = json.loads(render("json", result_of(skipped={"binary": 2})))
    assert doc["summary"]["skipped"] == {"binary": 2}


# --- CSV ------------------------------------------------------------------------


def test_csv_round_trips(sample_result):
    rows = list(csv.reader(io.StringIO(render("csv", sample_result))))
    assert rows[0][:4] == ["file", "line", "column", "rule_id"]
    assert len(rows) == 4  # header + 3 findings
    assert all(len(r) == len(rows[0]) for r in rows)


@pytest.mark.parametrize("prefix", ["=", "+", "-", "@"])
def test_csv_neutralises_formula_injection_from_file_names(prefix):
    hostile = f"{prefix}cmd|' /C calc'!A0.txt"
    text = render("csv", result_of(make_finding(uri=hostile)))
    cell = next(csv.reader(io.StringIO(text.split("\n", 1)[1])))[0]
    assert cell.startswith("'" + prefix), cell


def test_csv_quotes_commas_and_newlines_in_names():
    text = render("csv", result_of(make_finding(uri='we,ird\n"name".txt')))
    rows = list(csv.reader(io.StringIO(text)))
    assert len(rows) == 2 and rows[1][0] == 'we,ird\n"name".txt'


# --- SARIF ----------------------------------------------------------------------


def sarif_of(result):
    return json.loads(render("sarif", result))


def test_sarif_structure(sample_result):
    doc = sarif_of(sample_result)
    assert doc["version"] == "2.1.0" and doc["$schema"].endswith("sarif-2.1.0.json")
    (run,) = doc["runs"]
    assert run["tool"]["driver"]["name"] == "dlp-scanner"
    assert len(run["results"]) == 3
    rules = run["tool"]["driver"]["rules"]
    for res in run["results"]:
        assert (
            rules[res["ruleIndex"]]["id"] == res["ruleId"]
        )  # index points at its rule
        region = res["locations"][0]["physicalLocation"]["region"]
        assert region["startLine"] >= 1 and region["startColumn"] >= 1


def test_sarif_levels_and_security_severity():
    doc = sarif_of(
        result_of(
            make_finding(rule_id="A", severity="critical", uri="a"),
            make_finding(rule_id="B", severity="high", uri="b"),
            make_finding(rule_id="C", severity="medium", uri="c"),
            make_finding(rule_id="D", severity="low", uri="d"),
        )
    )
    levels = {r["ruleId"]: r["level"] for r in doc["runs"][0]["results"]}
    assert levels == {"A": "error", "B": "error", "C": "warning", "D": "note"}
    sev = {
        r["id"]: r["properties"]["security-severity"]
        for r in doc["runs"][0]["tool"]["driver"]["rules"]
    }
    assert sev == {"A": "9.5", "B": "8.0", "C": "5.5", "D": "3.0"}


def test_sarif_rule_severity_is_the_highest_among_its_findings():
    doc = sarif_of(
        result_of(
            make_finding(severity="low", uri="a"),
            make_finding(severity="critical", uri="b"),
        )
    )
    (rule,) = doc["runs"][0]["tool"]["driver"]["rules"]
    assert rule["properties"]["security-severity"] == "9.5"


def test_sarif_fingerprint_depends_on_place_not_on_the_secret():
    def fp(**kw):
        doc = sarif_of(result_of(make_finding(**kw)))
        return doc["runs"][0]["results"][0]["partialFingerprints"]["dlpFinding/v1"]

    assert fp(text="one@x.com") == fp(
        text="two@x.com"
    )  # nothing derived from the value
    assert fp(line=1) != fp(line=2)
    assert fp(uri="a.txt") != fp(uri="b.txt")


def test_sarif_uses_forward_slashes_and_handles_missing_position():
    doc = sarif_of(result_of(make_finding(uri="src/app/x.py", line=None, column=None)))
    loc = doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == "src/app/x.py"
    assert loc["region"] == {"startLine": 1, "startColumn": 1}


def test_sarif_empty_scan_has_no_results():
    (run,) = sarif_of(ScanResult(files_scanned=5))["runs"]
    assert run["results"] == [] and run["tool"]["driver"]["rules"] == []


# --- console --------------------------------------------------------------------


def test_console_lists_findings_and_summary(sample_result):
    out = render("console", sample_result)
    assert "[CRITICAL]" in out and "[HIGH    ]" in out and "[LOW     ]" in out
    assert "Scanned 1 file(s)" in out
    assert "3 finding(s): critical 1, high 1, low 1" in out
    assert "Compliance:" in out and "PCI-DSS 1" in out


def test_console_empty():
    out = render("console", ScanResult(files_scanned=2))
    assert "Scanned 2 file(s)" in out and "No findings." in out


def test_console_neutralises_terminal_escapes_and_bidi_overrides():
    hostile = "evil\x1b[31m\x07\u202egnp.exe"
    out = render("console", result_of(make_finding(uri=hostile)), color=False)
    assert "\x1b" not in out and "\x07" not in out and "\u202e" not in out
    assert "evil?[31m??gnp.exe" in out


def test_console_prints_rich_markup_literally():
    out = render("console", result_of(make_finding(uri="[red]bold[/red].txt")))
    assert "[red]bold[/red].txt" in out


def test_console_truncates_but_summary_counts_everything():
    findings = [make_finding(uri=f"f{i}.txt") for i in range(5)]
    out = render("console", result_of(*findings), max_findings=2)
    assert out.count("[LOW     ]") == 2
    assert "... and 3 more finding(s) not shown" in out
    assert "5 finding(s): low 5" in out
    unlimited = render("console", result_of(*findings), max_findings=0)
    assert unlimited.count("[LOW     ]") == 5 and "not shown" not in unlimited


def test_console_color_is_optional():
    result = result_of(make_finding(severity="critical"))
    assert "\x1b[" not in render("console", result, color=False)
    assert "\x1b[" in render("console", result, color=True)


def test_console_never_wraps_long_paths():
    long_path = "d/" * 200 + "file.txt"
    out = render("console", result_of(make_finding(uri=long_path)))
    assert any(long_path in line for line in out.splitlines())
