"""Match predictions against labels and compute precision, recall and F1."""

from collections import Counter, defaultdict
from dataclasses import dataclass, field

from dlp_scanner.engine import Engine
from evaluation.dataset import Document


def _overlaps(a_start: int, a_end: int, b_start: int, b_end: int) -> bool:
    return a_start < b_end and b_start < a_end


@dataclass
class Counts:
    tp: int = 0
    fp: int = 0
    fn: int = 0

    @property
    def precision(self) -> float | None:
        return self.tp / (self.tp + self.fp) if self.tp + self.fp else None

    @property
    def recall(self) -> float | None:
        return self.tp / (self.tp + self.fn) if self.tp + self.fn else None

    @property
    def f1(self) -> float | None:
        p, r = self.precision, self.recall
        if p is None or r is None or p + r == 0:
            return None
        return 2 * p * r / (p + r)


@dataclass
class Report:
    per_rule: dict[str, Counts] = field(default_factory=lambda: defaultdict(Counts))
    # recall split by whether a keyword sat next to the value: rule -> {True/False/None: Counts}
    by_context: dict[str, dict[bool | None, Counts]] = field(
        default_factory=lambda: defaultdict(lambda: defaultdict(Counts))
    )
    # recall by value variant (only generic secrets have variants): variant -> Counts
    by_variant: dict[str, Counts] = field(default_factory=lambda: defaultdict(Counts))
    # labels that were found, but reported under a different rule
    misclassified: Counter[tuple[str, str]] = field(default_factory=Counter)
    # false positives by the kind of look-alike line they landed on
    fp_by_category: Counter[str] = field(default_factory=Counter)
    negative_lines: Counter[str] = field(default_factory=Counter)
    documents: int = 0
    lines_scanned: int = 0

    @property
    def micro(self) -> Counts:
        total = Counts()
        for c in self.per_rule.values():
            total.tp, total.fp, total.fn = (
                total.tp + c.tp,
                total.fp + c.fp,
                total.fn + c.fn,
            )
        return total


def evaluate(documents: list[Document], engine: Engine | None = None) -> Report:
    """A prediction is a true positive if it has the labelled rule and overlaps the
    labelled span. Any other prediction is a false positive for the rule that made
    it; any label with no such prediction is a false negative."""
    engine = engine or Engine()
    report = Report()
    for doc in documents:
        report.documents += 1
        report.lines_scanned += doc.text.count("\n") + 1
        for neg in doc.negatives:
            report.negative_lines[neg.category] += 1
        predictions = engine.analyze(doc.text)
        used: set[int] = set()
        for label in doc.labels:
            hit = next(
                (
                    i
                    for i, p in enumerate(predictions)
                    if i not in used
                    and p.rule_id == label.rule_id
                    and _overlaps(p.start, p.end, label.start, label.end)
                ),
                None,
            )
            if hit is not None:
                used.add(hit)
                report.per_rule[label.rule_id].tp += 1
                report.by_context[label.rule_id][label.context].tp += 1
                if label.variant:
                    report.by_variant[label.variant].tp += 1
                continue
            report.per_rule[label.rule_id].fn += 1
            report.by_context[label.rule_id][label.context].fn += 1
            if label.variant:
                report.by_variant[label.variant].fn += 1
            other = next(
                (
                    p
                    for p in predictions
                    if _overlaps(p.start, p.end, label.start, label.end)
                ),
                None,
            )
            if other is not None:
                report.misclassified[(label.rule_id, other.rule_id)] += 1
        for i, p in enumerate(predictions):
            if i in used:
                continue
            report.per_rule[p.rule_id].fp += 1
            where = next(
                (n for n in doc.negatives if _overlaps(p.start, p.end, n.start, n.end)),
                None,
            )
            if where is not None:
                report.fp_by_category[where.category] += 1
            else:
                report.fp_by_category[
                    "(extra finding on a line with a real value)"
                ] += 1
    return report
