"""JSON report: complete, machine-readable, masked values only."""

import json

from dlp_scanner.models import ScanResult
from dlp_scanner.reporters._common import (
    TOOL_NAME,
    posix_uri,
    preview,
    sorted_findings,
    summary,
    tool_version,
)


def render(result: ScanResult) -> str:
    document = {
        "tool": {"name": TOOL_NAME, "version": tool_version()},
        "summary": summary(result),
        "findings": [
            {
                "rule_id": f.match.rule_id,
                "rule": f.match.rule_name,
                "severity": f.severity,
                "score": round(f.match.score, 2),
                "file": posix_uri(f),
                "line": f.location.line,
                "column": f.location.column,
                "preview": preview(f),
                "context_keywords": list(f.match.context_keywords),
                "compliance": list(f.match.compliance_frameworks),
            }
            for f in sorted_findings(result)
        ],
    }
    return json.dumps(document, indent=2) + "\n"
