"""Assemble seeded documents of mixed positive and negative lines."""

import random
from collections.abc import Callable
from dataclasses import dataclass, field

from evaluation import generators as g
from evaluation.negatives import NEGATIVES


@dataclass(frozen=True)
class Label:
    """A true sensitive value. ``context`` is True when a rule keyword was placed
    next to it, False for a bare value, None for rules that don't use keywords."""

    rule_id: str
    start: int
    end: int
    context: bool | None
    variant: str | None = None  # e.g. the kind of secret value


@dataclass(frozen=True)
class NegativeSpan:
    """A whole line that contains nothing sensitive."""

    category: str
    start: int
    end: int


@dataclass
class Document:
    text: str
    labels: list[Label] = field(default_factory=list)
    negatives: list[NegativeSpan] = field(default_factory=list)


# template, has_context. Bare templates avoid every rule keyword on purpose.
_Template = tuple[str, bool | None]


@dataclass(frozen=True)
class Positive:
    rule_id: str
    generate: Callable[[random.Random], str]
    templates: tuple[_Template, ...]


def _keywordless(*templates: str) -> tuple[_Template, ...]:
    return tuple((t, None) for t in templates)


POSITIVES: tuple[Positive, ...] = (
    Positive(
        "FIN_CREDIT_CARD_VISA",
        g.visa,
        (
            ("card number: {v}", True),
            ("Paid with Visa {v} today", True),
            ("credit card {v}", True),
            ("payment {v} received", True),
            ("ref {v}", False),
            ("{v}", False),
            ("value={v}", False),
        ),
    ),
    Positive(
        "PII_EMAIL",
        g.email,
        (
            ("email: {v}", True),
            ("contact {v} for details", True),
            ("From: {v}", False),
            ("{v}", False),
            ("owner={v}", False),
        ),
    ),
    Positive(
        "PII_PHONE_IN",
        g.phone_in,
        (
            ("mobile: {v}", True),
            ("call me on {v}", True),
            ("phone {v}", True),
            ("ref {v}", False),
            ("{v}", False),
        ),
    ),
    Positive(
        "PII_AADHAAR",
        g.aadhaar,
        (
            ("Aadhaar: {v}", True),
            ("aadhaar number {v}", True),
            ("UIDAI id {v}", True),
            ("ref {v}", False),
            ("{v}", False),
            ("value={v}", False),
        ),
    ),
    Positive(
        "PII_PAN_IN",
        g.pan_in,
        (
            ("PAN: {v}", True),
            ("income tax PAN {v}", True),
            ("ref {v}", False),
            ("{v}", False),
        ),
    ),
    Positive(
        "PII_SSN_US",
        g.ssn_us,
        (
            ("SSN: {v}", True),
            ("social security {v}", True),
            ("ref {v}", False),
            ("{v}", False),
        ),
    ),
    # No format of its own: found only by randomness, and only next to a keyword.
    Positive(
        "CRED_HIGH_ENTROPY",
        g.opaque_token,
        (
            ("signing secret {v}", True),
            ("Authorization: Basic {v}", True),
            ("the api key is {v}", True),
            ("credential {v}", True),
            ("ref {v}", False),
            ("{v}", False),
        ),
    ),
    Positive(
        "CRED_AWS_ACCESS_KEY",
        g.aws_key,
        _keywordless("AWS_ACCESS_KEY_ID={v}", "ref {v}", "{v}"),
    ),
    Positive(
        "CRED_GITHUB_TOKEN",
        g.github_token,
        _keywordless("GITHUB_TOKEN={v}", "ref {v}", "{v}"),
    ),
    Positive(
        "CRED_SLACK_TOKEN",
        g.slack_token,
        _keywordless("SLACK_TOKEN={v}", "ref {v}", "{v}"),
    ),
    Positive(
        "CRED_GOOGLE_API_KEY",
        g.google_key,
        _keywordless("GOOGLE_KEY={v}", "ref {v}", "{v}"),
    ),
    Positive(
        "CRED_JWT",
        g.jwt,
        (("Authorization: Bearer {v}", True), ("ref {v}", False), ("{v}", False)),
    ),
    Positive("CRED_PRIVATE_KEY", g.private_key_header, _keywordless("{v}")),
)


def _secret_line(rng: random.Random) -> tuple[str, str, str]:
    template = rng.choice(g.SECRET_FORMATS)
    key = rng.choice(g.SECRET_KEYS)
    value, variant = g.secret_value(rng)
    return template.replace("{k}", key), value, variant


def build_documents(seed: int, n_docs: int = 200, lines_per_doc: int = 30,
                    positive_rate: float = 0.35) -> list[Document]:  # fmt: skip
    """Deterministic for a given seed. Lines from different documents never mix,
    but lines within one do, so context can leak between neighbours exactly as it
    would in a real file."""
    rng = random.Random(seed)
    rule_choices = [p.rule_id for p in POSITIVES] + ["CRED_GENERIC_SECRET"]
    by_rule = {p.rule_id: p for p in POSITIVES}
    categories = sorted(NEGATIVES)
    docs: list[Document] = []
    for _ in range(n_docs):
        doc = Document(text="")
        lines: list[str] = []
        offset = 0
        for _ in range(lines_per_doc):
            if rng.random() < positive_rate:
                rule_id = rng.choice(rule_choices)
                if rule_id == "CRED_GENERIC_SECRET":
                    template, value, variant = _secret_line(rng)
                    line = template.replace("{v}", value)
                    start = offset + line.index(value)
                    doc.labels.append(
                        Label(rule_id, start, start + len(value), None, variant)
                    )
                else:
                    spec = by_rule[rule_id]
                    template, has_context = rng.choice(spec.templates)
                    value = spec.generate(rng)
                    line = template.replace("{v}", value)
                    start = offset + line.index(value)
                    doc.labels.append(
                        Label(rule_id, start, start + len(value), has_context)
                    )
            else:
                category = rng.choice(categories)
                line = NEGATIVES[category](rng)
                doc.negatives.append(NegativeSpan(category, offset, offset + len(line)))
            lines.append(line)
            offset += len(line) + 1
        doc.text = "\n".join(lines)
        docs.append(doc)
    return docs
