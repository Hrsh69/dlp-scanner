"""Run the evaluation and print or write a Markdown report.

python -m evaluation.run --seed 11                 # development seed
python -m evaluation.run --seed 2026 --write docs/EVALUATION.md
"""

import argparse
import platform
import sys
from pathlib import Path

from dlp_scanner.engine import Engine
from evaluation.dataset import build_documents
from evaluation.metrics import Counts, Report, evaluate

THRESHOLDS = (0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9)


def _pct(value: float | None) -> str:
    return "n/a" if value is None else f"{value:.3f}"


def _row(name: str, c: Counts) -> str:
    return f"| `{name}` | {c.tp} | {c.fp} | {c.fn} | {_pct(c.precision)} | {_pct(c.recall)} | {_pct(c.f1)} |"


def render(report: Report, seed: int, sweep: list[tuple[float, Counts]]) -> str:
    out: list[str] = []
    micro = report.micro
    out.append(
        f"Seed `{seed}`: {report.documents} documents, {report.lines_scanned} lines, "
        f"{sum(c.tp + c.fn for c in report.per_rule.values())} labelled values, "
        f"{sum(report.negative_lines.values())} look-alike lines.\n"
    )
    out.append("### Per rule (default settings)\n")
    out.append(
        "| Rule | TP | FP | FN | Precision | Recall | F1 |\n|---|---|---|---|---|---|---|"
    )
    for rule_id in sorted(report.per_rule):
        out.append(_row(rule_id, report.per_rule[rule_id]))
    out.append(_row("ALL (micro)", micro).replace("`ALL (micro)`", "**All (micro)**"))
    out.append("\n### Recall with and without a nearby keyword\n")
    out.append("| Rule | With keyword | Bare value |\n|---|---|---|")
    for rule_id in sorted(report.by_context):
        ctx = report.by_context[rule_id]
        if True not in ctx and False not in ctx:
            continue
        with_kw = ctx.get(True, Counts())
        bare = ctx.get(False, Counts())
        out.append(
            f"| `{rule_id}` | {_pct(with_kw.recall)} ({with_kw.tp}/{with_kw.tp + with_kw.fn}) "
            f"| {_pct(bare.recall)} ({bare.tp}/{bare.tp + bare.fn}) |"
        )
    if report.by_variant:
        out.append("\n### Hard-coded secret recall by value type\n")
        out.append("| Value type | Recall |\n|---|---|")
        for variant, c in sorted(report.by_variant.items()):
            out.append(f"| {variant} | {_pct(c.recall)} ({c.tp}/{c.tp + c.fn}) |")
    out.append("\n### False positives by look-alike category\n")
    out.append("| Look-alike | False positives | Lines of this kind |\n|---|---|---|")
    for category, n in report.fp_by_category.most_common():
        out.append(f"| {category} | {n} | {report.negative_lines.get(category, '-')} |")
    if not report.fp_by_category:
        out.append("| (none) | 0 | - |")
    if report.misclassified:
        out.append("\n### Found, but reported under a different rule\n")
        out.append("| Labelled as | Reported as | Count |\n|---|---|---|")
        for (want, got), n in report.misclassified.most_common():
            out.append(f"| `{want}` | `{got}` | {n} |")
    out.append("\n### Threshold sweep (`--min-score`)\n")
    out.append("| min_score | Precision | Recall | F1 |\n|---|---|---|---|")
    for t, c in sweep:
        out.append(
            f"| {t:.1f} | {_pct(c.precision)} | {_pct(c.recall)} | {_pct(c.f1)} |"
        )
    return "\n".join(out) + "\n"


def run(seed: int, n_docs: int) -> tuple[Report, list[tuple[float, Counts]]]:
    docs = build_documents(seed, n_docs=n_docs)
    report = evaluate(docs, Engine())
    sweep = [(t, evaluate(docs, Engine(min_score=t)).micro) for t in THRESHOLDS]
    return report, sweep


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m evaluation.run")
    parser.add_argument("--seed", type=int, default=11)
    parser.add_argument("--docs", type=int, default=200)
    parser.add_argument(
        "--write", type=Path, help="write the Markdown report to this file"
    )
    args = parser.parse_args(argv)
    report, sweep = run(args.seed, args.docs)
    text = render(report, args.seed, sweep)
    if args.write:
        args.write.write_text(text, encoding="utf-8")
        print(
            f"wrote {args.write} (python {platform.python_version()})", file=sys.stderr
        )
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
