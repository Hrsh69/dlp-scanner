"""SARIF 2.1.0 report, for GitHub Code Scanning and other SARIF consumers."""

import hashlib
import json

from dlp_scanner.models import Finding, ScanResult
from dlp_scanner.reporters._common import (
    TOOL_NAME,
    TOOL_URL,
    posix_uri,
    preview,
    sorted_findings,
    tool_version,
)

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
# GitHub shows rule severity from "security-severity" (a 0-10 string; bands:
# >9 critical, 7-8.9 high, 4-6.9 medium, <4 low).
_SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0"}
_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def _fingerprint(finding: Finding) -> str:
    # Built from rule + place only. Hashing the matched value would let anyone
    # brute-force short secrets (cards, SSNs, Aadhaar) back out of the report.
    key = f"{finding.match.rule_id}|{posix_uri(finding)}|{finding.location.line}"
    return hashlib.sha256(key.encode()).hexdigest()[:32]


def render(result: ScanResult) -> str:
    findings = sorted_findings(result)

    # One SARIF rule per rule ID seen; its security-severity is the highest
    # severity any of its findings reached.
    top: dict[str, Finding] = {}
    for f in findings:
        current = top.get(f.match.rule_id)
        if current is None or _RANK[f.severity] > _RANK[current.severity]:
            top[f.match.rule_id] = f
    rules = {
        rule_id: {
            "id": rule_id,
            "name": f.match.rule_name,
            "shortDescription": {"text": f.match.rule_name},
            "properties": {
                "tags": ["security", *sorted(f.match.compliance_frameworks)],
                "security-severity": _SECURITY_SEVERITY[f.severity],
            },
        }
        for rule_id, f in top.items()
    }
    rule_ids = sorted(rules)
    index = {rule_id: i for i, rule_id in enumerate(rule_ids)}

    results = [
        {
            "ruleId": f.match.rule_id,
            "ruleIndex": index[f.match.rule_id],
            "level": _LEVEL[f.severity],
            "message": {"text": f"{f.match.rule_name} detected: {preview(f)}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": posix_uri(f)},
                        "region": {
                            "startLine": f.location.line or 1,
                            "startColumn": f.location.column or 1,
                        },
                    }
                }
            ],
            "partialFingerprints": {"dlpFinding/v1": _fingerprint(f)},
        }
        for f in findings
    ]

    document = {
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": tool_version(),
                        "informationUri": TOOL_URL,
                        "rules": [rules[rule_id] for rule_id in rule_ids],
                    }
                },
                "results": results,
                "properties": {
                    "filesScanned": result.files_scanned,
                    "skipped": dict(sorted(result.skipped.items())),
                },
            }
        ],
    }
    return json.dumps(document, indent=2) + "\n"
