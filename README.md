# dlp-scanner

[![CI](https://github.com/Hrsh69/dlp-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/Hrsh69/dlp-scanner/actions/workflows/ci.yml)

A command-line scanner that finds sensitive data in files: personal data (PII), payment cards and
hard-coded secrets. Each finding is validated (checksums, not just regexes), scored by context,
assigned a severity, mapped to compliance frameworks, and reported with the value **masked**.
Output goes to the terminal, JSON, CSV or **SARIF** (GitHub Code Scanning), and the exit code
makes it usable as a CI gate.

> **Scope.** This scans text files on disk. It is not an enterprise DLP product: there is no
> endpoint, email or network enforcement, and PDF/Office/database/packet-capture scanning are
> [not implemented yet](#limitations-and-roadmap).

## Install

Requires Python 3.11 or newer. It is not published on PyPI; install from source:

```bash
git clone https://github.com/Hrsh69/dlp-scanner.git
cd dlp-scanner
python -m venv .venv && source .venv/bin/activate
pip install -e .
dlp-scan version
```

## Quick start

```bash
dlp-scan scan path/to/project
```

```text
[HIGH    ] app/config/prod.env:2:14  Hardcoded secret assignment (CRED_GENERIC_SECRET)  score=0.60  **************ue99
[CRITICAL] app/config/prod.env:3:19  AWS access key ID (CRED_AWS_ACCESS_KEY)  score=1.00  ****************MPLE
[LOW     ] app/customers.csv:2:7  Email address (PII_EMAIL)  score=0.70  *************
[HIGH    ] app/customers.csv:2:32  Visa card number (FIN_CREDIT_CARD_VISA)  score=0.60  ***************6467
[LOW     ] app/customers.csv:3:7  Email address (PII_EMAIL)  score=0.70  *************

Scanned 3 file(s); skipped 1 (binary: 1)
5 finding(s): critical 1, high 2, low 2
Compliance: CCPA 2, DPDP 2, GDPR 2, SOC2 2, PCI-DSS 1
```

Values are never printed in full. A card shows only its last four digits, and anything shorter than
16 characters is fully masked.

## Command reference

`dlp-scan scan PATH [OPTIONS]`

| Option | Default | Meaning |
|---|---|---|
| `--config`, `-c FILE` | `./.dlp-scanner.yml` if present | Settings file (see below). |
| `--min-score FLOAT` | `0.5` | Minimum confidence, 0 to 1. Overrides the config file. |
| `--fail-on LEVEL` | `medium` | Exit 1 if any finding is at or above `low`, `medium`, `high` or `critical`. `none` never fails. |
| `--format`, `-f FORMAT` | `console` | `console`, `json`, `csv` or `sarif`. |
| `--output`, `-o FILE` | stdout | Write the report to a file (created with mode `0600`). |
| `--max-findings N` | `200` | Console format only: how many findings to print (`0` = all). Counts in the summary always cover everything. |

**Exit codes:** `0` clean (or only findings below `--fail-on`), `1` findings at or above
`--fail-on`, `2` usage or configuration error.

## Configuration

`.dlp-scanner.yml` in the **current working directory** (or pass `--config`). Every key is
optional, and an empty file means defaults. Unknown keys are an error, so a typo such as
`min_scroe` fails loudly instead of being ignored.

```yaml
min_score: 0.5            # 0-1, findings below this are dropped
entropy: true             # detect random-looking tokens near words like "secret"
allowlist:                # exact values to ignore (spaces/dashes are ignored for numbers)
  - "4111 1111 1111 1111"
disabled_rules:           # rule IDs from the table below; unknown IDs are an error
  - PII_PHONE_IN
exclude_dirs: [vendor]    # directory names to skip, added to the built-in list
max_file_bytes: 10485760  # files larger than this are skipped (default 10 MiB)
```

Directories skipped by default: `.git`, `.hg`, `.svn`, `.idea`, `.venv`, `venv`, `node_modules`,
`__pycache__`, `.mypy_cache`, `.pytest_cache`, `.ruff_cache`, `.tox`, `dist`, `build`.

## How detection works

1. **Candidate:** a regular expression finds a possible value.
2. **Validation:** a checksum or sanity check rejects look-alikes: Luhn for cards, Verhoeff for
   Aadhaar, issuance rules for US SSNs, a shape check for hard-coded secrets.
3. **Context score:** each rule has a base score. If one of its keywords (for example `card`,
   `aadhaar`, `mobile`) appears within 60 characters of the value **on the same line**, the score rises by 0.2. (A keyword on a
   neighbouring line used to count; the [evaluation](docs/EVALUATION.md) showed that it created false positives.)
4. **Threshold:** findings below `min_score` are dropped. Weak rules such as phone numbers and
   Aadhaar numbers have base scores *below* the default threshold on purpose: roughly 1 in 10
   random 12-digit numbers passes the Aadhaar checksum, so they are only reported with context.
5. **Overlaps:** if several rules match the same text, the highest score (then the longest match)
   wins.
6. **Severity:** each rule has a severity for the kind of data it finds; it drops one level when the
   score is under 0.6.

Worked example: `credit card 4539 1488 0343 6467` matches the Visa rule (base 0.60), passes Luhn,
and the word `card` nearby lifts it to 0.80, giving a `high` finding.

## Detection rules

"Needs context" means the base score is below the default `min_score`, so the finding only appears
when a keyword is nearby.

| Rule ID | Detects | Severity | Base score | Needs context | Frameworks |
|---|---|---|---|---|---|
| `FIN_CREDIT_CARD_VISA` | Visa card number | high | 0.60 | no | PCI-DSS |
| `PII_EMAIL` | Email address | low | 0.70 | no | GDPR, DPDP, CCPA |
| `PII_PHONE_IN` | Indian mobile number | low | 0.40 | yes | GDPR, DPDP |
| `PII_AADHAAR` | Aadhaar number | high | 0.45 | yes | DPDP |
| `PII_PAN_IN` | Indian PAN | high | 0.70 | no | DPDP |
| `PII_SSN_US` | US Social Security Number | high | 0.60 | no | HIPAA, CCPA |
| `CRED_AWS_ACCESS_KEY` | AWS access key ID | critical | 0.95 | no | SOC2 |
| `CRED_GITHUB_TOKEN` | GitHub token | critical | 0.95 | no | SOC2 |
| `CRED_SLACK_TOKEN` | Slack token | critical | 0.90 | no | SOC2 |
| `CRED_GOOGLE_API_KEY` | Google API key | high | 0.90 | no | SOC2 |
| `CRED_JWT` | JSON Web Token | high | 0.85 | no | SOC2 |
| `CRED_PRIVATE_KEY` | Private key header | critical | 0.99 | no | SOC2 |
| `CRED_GENERIC_SECRET` | Hardcoded secret assignment | high | 0.60 | no | SOC2 |
| `CRED_HIGH_ENTROPY` | High-entropy string (unstructured secrets) | medium | 0.45 | yes | SOC2 |

## Accuracy

Measured on a labelled synthetic benchmark (three held-out seeds, about 2,000 sensitive values and
3,900 look-alike lines each):

| | Precision | Recall | F1 |
|---|---|---|---|
| Before the evaluation-driven fixes | 0.922 | 0.899 | 0.910 |
| **Current** | **0.987** | **0.898** | **0.940** |

The evaluation found five real bugs and weaknesses, including hard-coded secrets in JSON and Python
dicts being missed entirely and context leaking between lines, and false positives fell by about
85%. Recall did not improve and is capped near 0.90 by design. **The benchmark is synthetic and
written by the scanner's author, so it guards against regressions but does not prove real-world
accuracy.** Per-rule results, the full list of known weaknesses, the method and how to reproduce it
are in [docs/EVALUATION.md](docs/EVALUATION.md).

## Output formats

* **console**: one line per finding plus a summary (counts by severity and framework).
* **json**: complete and machine-readable: `tool`, `summary`, and a `findings` array.
* **csv**: one row per finding. Cells starting with `=`, `+`, `-` or `@` are prefixed with `'` so a
  hostile file name cannot become a spreadsheet formula.
* **sarif**: SARIF 2.1.0. The generated files validate against the official OASIS schema.

Upload to GitHub Code Scanning (this snippet has not been run on GitHub yet):

```yaml
permissions:
  contents: read
  security-events: write
steps:
  - uses: actions/checkout@v4
  - run: pip install git+https://github.com/Hrsh69/dlp-scanner.git
  - run: dlp-scan scan . --format sarif --output dlp.sarif --fail-on none
  - uses: github/codeql-action/upload-sarif@v3
    with:
      sarif_file: dlp.sarif
```

## Security design

A tool that handles secrets should not leak them or be steerable by what it scans.

* **Masked everywhere:** no report format contains a raw matched value, and `repr()` of a match
  hides it so it cannot end up in logs or tracebacks.
* **Config comes from your working directory, never from the scanned path.** Otherwise a
  repository could ship a `.dlp-scanner.yml` that allowlists its own secrets.
* **Safe YAML only**, strict validation, unknown keys rejected.
* **Symlinks are not followed**, and FIFOs and devices are never opened, so a scan cannot be
  redirected outside the target or hang.
* **Hostile file names:** control characters and bidirectional overrides are replaced in console
  output, and CSV formula prefixes are neutralised.
* **Reports are written with mode `0600`:** a report maps out where sensitive data lives.
* **SARIF fingerprints** are derived from rule, file and line, never from the value, so short
  secrets cannot be brute-forced back out of a report.
* **Linear-time patterns** on long unbroken input are covered by a regression test.

## Limitations and roadmap

Known limitations:

* Plain-text files only (UTF-8 and UTF-16). Binary files are skipped and counted.
* Detection is regex plus checksum plus context heuristics, so it has false positives and false
  negatives. On a synthetic benchmark it reaches precision 0.99 and recall 0.90 (see
  [Accuracy](#accuracy)); **accuracy on real-world data has not been measured**.
* Aadhaar numbers, Indian mobile numbers and unlabelled random tokens are only reported when a
  keyword such as `aadhaar` or `mobile` is on the same line. A bare one is missed, by design.
* Only 16-digit Visa cards are detected, and context keywords are English.
* Context is per line: a header line (such as a CSV `phone` column) does not boost the values below it.
* Tested on Linux and macOS only.

Not implemented yet (the package layout has empty placeholders for these):

* PDF, Word, Excel, email and archive extraction
* Database scanning
* Network capture and DNS-exfiltration analysis
* Exact data matching, document fingerprinting, OCR

## Development

```bash
pip install -e ".[dev]"
pytest -q
ruff check src tests evaluation && ruff format --check src tests evaluation
mypy src evaluation
python -m evaluation.run --seed 2026    # accuracy report (see docs/EVALUATION.md)
```

Fake secrets in tests are assembled from parts at runtime so the repository never contains a
complete credential-looking string.

```text
src/dlp_scanner/
  cli.py                  entry point (dlp-scan)
  commands/scan.py        the scan command
  config.py               .dlp-scanner.yml loading and validation
  engine.py               runs detectors, applies the threshold, resolves overlaps
  models.py               Location, TextChunk, DetectionRule, DetectorMatch, Finding, ScanResult
  scoring.py              severity
  redaction.py            masking
  compliance.py           roll-ups by severity and framework
  detectors/              pattern, context, entropy, validators, registry, rules/
  extractors/plaintext.py text reading, binary and size checks
  scanners/file_scanner.py directory walk, symlink and special-file handling
  reporters/              console, json, csv, sarif
evaluation/               seeded benchmark: generators, look-alikes, metrics (not installed)
```

Accuracy evaluation: see [docs/EVALUATION.md](docs/EVALUATION.md). Releasing: see [docs/RELEASING.md](docs/RELEASING.md).
