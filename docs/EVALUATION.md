# Accuracy evaluation

How well does the scanner actually work? This page answers that with a labelled benchmark, and is
equally clear about what the benchmark cannot tell you.

## Summary

Measured on three held-out seeds (2026, 2027, 2028; 200 documents each, about 2,050 to 2,100 labelled values
and about 3,900 look-alike lines per seed). These seeds were not used while fixing the problems below.

| | Precision | Recall | F1 | False positives per run | Missed values per run |
|---|---|---|---|---|---|
| Before the fixes (Milestone 3) | 0.922 | 0.899 | 0.910 | 158 | 209 |
| **After the fixes** | **0.987** | **0.898** | **0.940** | **24** | 211 |

False positives fell by about 85%. **Recall did not improve**: one fix recovered
real secrets, but removing accidental cross-line matches gave some of that back, and a deliberate
precision-first design (below) caps it near 0.90.

Per seed, after the fixes: seed 2026: precision 0.987, recall 0.897, F1 0.940, seed 2027: precision 0.987, recall 0.900, F1 0.942, seed 2028: precision 0.987, recall 0.896, F1 0.939.

> **Read this before quoting these numbers.** The benchmark is synthetic and was written by the same
> author as the scanner. Positives are valid by construction and the look-alikes are the ones the
> author thought of. The numbers show how the scanner handles *those* cases and guard against
> regressions; they are **not** a claim about accuracy on real company data, which has not been
> measured.

## What the evaluation found

The first run (development seed 11, before any detection change) scored precision 0.935, recall
0.901, F1 0.918, and pointed at five concrete problems. Each was fixed separately, with a regression
test, and re-measured on the same seed:

| # | Problem found | Fix | Effect (seed 11) |
|---|---|---|---|
| 1 | Valid Google API keys ending in `-` were missed (trailing `\b` cannot match after `-`) | Use a negative lookahead instead | Rule recall 0.963 to 1.000 |
| 2 | **Context leaked between lines**: an unrelated `password` line above a random token promoted it to a finding. 1 in 3 plain base64 lines was flagged | Context keywords only count on the same line | Precision 0.937 to 0.977; false positives 129 to 45 |
| 3 | `git@github.com:org/repo.git` was reported as an email address (30 false positives) | Skip the local part `git@` | Precision 0.977 to 0.992 |
| 4 | A specific rule lost to the generic entropy detector when a keyword gave the latter a higher score (12 values found under the wrong rule) | Overlaps prefer the more severe rule, then score, then length | Misclassified 12 to 0 |
| 5 | **Hard-coded secrets with quoted keys were never detected** (`"password": "..."` in JSON, `'client_secret': '...'` in Python dicts): 19 of 19 missed | Allow a closing quote after the key | Random-token secret recall 0.83 to 1.00; overall recall 0.902 to 0.912 |

After these, development-seed results were precision 0.993, recall 0.912, F1 0.951. The held-out F1
of about 0.94 is a little lower, which is the expected gap from tuning on one seed. The dataset
later gained positive examples for the entropy detector, which had none; all numbers on this page
are from that final dataset.

## Known weaknesses (measured, deliberately not fixed)

* **Aadhaar numbers, Indian mobile numbers and unlabelled random tokens are never reported without
  a keyword on the same line** (recall 0 of 65, 0 of 55 and 0 of 52 on seed 2026; with a keyword:
  100%, 100% and 90%). About 1 in 10 random 12-digit numbers passes the Aadhaar checksum, so
  reporting bare ones would flood real logs. A genuine Aadhaar number sitting alone in a file will
  be missed. Lower `min_score` (see the sweep below) to trade precision for recall.
* **Random 16-digit IDs that happen to pass the Luhn check are reported as Visa cards** (Visa
  precision about 0.85 to 0.86). They are indistinguishable from real card numbers without context.
* **Hard-coded passwords without a digit, or shorter than 8 characters, are missed** (passphrases:
  0%; short passwords: about half). A looser rule would match ordinary code such as `password = config`.
* **A header line no longer boosts the values below it**, so a CSV `phone` column does not make
  bare numbers beneath it phone findings. This is the price of fixing problem 2.
* **The entropy detector needs a keyword on the same line** and still misses about 10% of the
  32 to 48 character tokens it is given (103 of 114 on seed 2026), because a short random string
  often measures below the 4.5 bits per character threshold.
* Only 16-digit Visa cards, Indian and US identifiers, and English keywords are covered.

## Detailed results (seed 2026, after the fixes)

Seed `2026`: 200 documents, 6000 lines, 2046 labelled values, 3954 look-alike lines.

### Per rule (default settings)

| Rule | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| `CRED_AWS_ACCESS_KEY` | 158 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| `CRED_GENERIC_SECRET` | 115 | 0 | 27 | 1.000 | 0.810 | 0.895 |
| `CRED_GITHUB_TOKEN` | 125 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| `CRED_GOOGLE_API_KEY` | 149 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| `CRED_HIGH_ENTROPY` | 103 | 0 | 63 | 1.000 | 0.620 | 0.766 |
| `CRED_JWT` | 142 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| `CRED_PRIVATE_KEY` | 155 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| `CRED_SLACK_TOKEN` | 137 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| `FIN_CREDIT_CARD_VISA` | 148 | 24 | 0 | 0.860 | 1.000 | 0.925 |
| `PII_AADHAAR` | 81 | 0 | 65 | 1.000 | 0.555 | 0.714 |
| `PII_EMAIL` | 141 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| `PII_PAN_IN` | 147 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| `PII_PHONE_IN` | 73 | 0 | 55 | 1.000 | 0.570 | 0.726 |
| `PII_SSN_US` | 162 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| **All (micro)** | 1836 | 24 | 210 | 0.987 | 0.897 | 0.940 |

### Recall with and without a nearby keyword

| Rule | With keyword | Bare value |
|---|---|---|
| `CRED_HIGH_ENTROPY` | 0.904 (103/114) | 0.000 (0/52) |
| `CRED_JWT` | 1.000 (53/53) | 1.000 (89/89) |
| `FIN_CREDIT_CARD_VISA` | 1.000 (88/88) | 1.000 (60/60) |
| `PII_AADHAAR` | 1.000 (81/81) | 0.000 (0/65) |
| `PII_EMAIL` | 1.000 (58/58) | 1.000 (83/83) |
| `PII_PAN_IN` | 1.000 (80/80) | 1.000 (67/67) |
| `PII_PHONE_IN` | 1.000 (73/73) | 0.000 (0/55) |
| `PII_SSN_US` | 1.000 (84/84) | 1.000 (78/78) |

### Hard-coded secret recall by value type

| Value type | Recall |
|---|---|
| passphrase, no digit | 0.000 (0/18) |
| random token | 1.000 (106/106) |
| short password | 0.500 (9/18) |

### False positives by look-alike category

| Look-alike | False positives | Lines of this kind |
|---|---|---|
| random_16_digit_id | 24 | 211 |

### Threshold sweep (`--min-score`)

| min_score | Precision | Recall | F1 |
|---|---|---|---|
| 0.3 | 0.804 | 0.979 | 0.883 |
| 0.4 | 0.804 | 0.979 | 0.883 |
| 0.5 | 0.987 | 0.897 | 0.940 |
| 0.6 | 0.987 | 0.897 | 0.940 |
| 0.7 | 1.000 | 0.648 | 0.786 |
| 0.8 | 1.000 | 0.575 | 0.730 |
| 0.9 | 1.000 | 0.380 | 0.550 |

## Method

* **Dataset**: `evaluation/dataset.py` builds documents of 30 lines from a seeded generator: about
  35% lines containing one labelled sensitive value and the rest look-alikes. Documents mix both so
  that neighbouring lines can influence each other, as in real files.
* **Positives** (`evaluation/generators.py`) are valid by construction. The generators are tested
  against published Luhn and Verhoeff vectors and against the scanner's own regex and validator for
  every rule. That test is how problem 1 was found.
* **Look-alikes** (`evaluation/negatives.py`): 19 categories, including random IDs, UUIDs, git
  hashes, placeholders, code, and prose that mentions card or password without containing a value.
* **Matching**: a finding is a true positive if it has the labelled rule and overlaps the labelled
  span. Any other finding is a false positive for the rule that made it, and a label with no such
  finding is a false negative. A value found under the wrong rule therefore counts as both.
* **Held-out discipline**: detection code was changed only while looking at seed 11. Seeds 2026 to
  2028 were run after the code was frozen. (The entropy-detector examples were added afterwards;
  that changed the dataset but no detection code was tuned against those seeds.)

## Reproduce

```bash
pip install -e ".[dev]"
python -m evaluation.run --seed 2026                      # print the report
python -m evaluation.run --seed 2026 --write /tmp/eval.md # or write it to a file
pytest tests/test_evaluation.py                           # accuracy floors, run in CI
```

To reproduce the "before" row, check out the source from before the fixes (the commit titled
*Add README, CI workflow, release notes and repo self-scan config*) while keeping the current
`evaluation/` directory, then run the same command:
`git checkout <that commit> -- src && python -m evaluation.run --seed 2026`.

This page was generated with Python 3.12.3. Numbers do not depend on the
platform, but a different Python version may draw a different random dataset from the same seed.
