"""Roll findings up by severity and compliance framework."""

from collections import Counter

from dlp_scanner.models import SEVERITIES, Finding

FRAMEWORKS = {
    "GDPR": "EU General Data Protection Regulation",
    "DPDP": "India Digital Personal Data Protection Act, 2023",
    "PCI-DSS": "Payment Card Industry Data Security Standard",
    "HIPAA": "US Health Insurance Portability and Accountability Act",
    "CCPA": "California Consumer Privacy Act",
    "SOC2": "SOC 2 (handling of credentials and secrets)",
}


def by_severity(findings: list[Finding]) -> dict[str, int]:
    """Counts per severity, most severe first; severities with no findings are omitted."""
    counts = Counter(f.severity for f in findings)
    return {s: counts[s] for s in reversed(SEVERITIES) if counts[s]}


def by_framework(findings: list[Finding]) -> dict[str, int]:
    """Findings per framework, most frequent first.

    A finding tagged with several frameworks counts once for each of them,
    so the numbers can add up to more than the number of findings.
    """
    counts: Counter[str] = Counter()
    for f in findings:
        counts.update(f.match.compliance_frameworks)
    return dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])))
