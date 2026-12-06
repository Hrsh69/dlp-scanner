# Releasing

Run these from a clean checkout of `main`. Nothing here publishes anything on its own: each step is
a command you run.

## Before tagging

1. CI is green on `main` (all four Python versions, plus the `package` job).
2. The README matches the code. `tests/test_readme.py` fails if a rule ID or CLI option is missing
   from it, but it cannot check prose; re-read the limitations section.
3. Scan the repository with itself and look at what it reports:
   `dlp-scan scan . --fail-on low`
4. Decide on a license and add a `LICENSE` file. The repository has none yet, which means that by
   default nobody else may legally use or copy the code.
5. Skim `git log -p` for anything that should not be public. The scanner only checks the working
   tree, not history.

## Build and verify

```bash
# bump `version` in pyproject.toml first
python -m pip install --upgrade build twine
rm -rf dist && python -m build
twine check dist/*
python -m venv /tmp/release-check && /tmp/release-check/bin/pip install dist/*.whl
/tmp/release-check/bin/dlp-scan version
```

## Tag and publish a GitHub release

```bash
git tag -a vX.Y.Z -m "dlp-scanner X.Y.Z"
git push origin vX.Y.Z
gh release create vX.Y.Z dist/* --generate-notes   # or use the GitHub web UI
```

## PyPI (optional)

Prefer PyPI "trusted publishing" from GitHub Actions over a long-lived API token. If you do use a
token, keep it in a GitHub secret or your keychain and never commit it (this scanner will flag it).
