# Contributing to tapewright

Thanks for taking a look. This project is small on purpose, and the bar is
"would I want to maintain this in a year?".

## Getting set up

```bash
git clone https://github.com/bilias20232022-star/Tapewright
cd Tapewright
python -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
pytest -q                       # should pass with no network access
ruff check src tests examples
mypy
```

You do **not** need an `XAI_API_KEY` to develop, test, or run the example demo.
Only `examples/01_record_fix.py` and the opt-in live test talk to the API.

## What a good change looks like

- **Tests first.** Every behaviour change needs a test that fails without it. The
  test suite is the specification; see `tests/test_core.py` for the replay state
  machine and `tests/test_unidiff.py` for the adversarial diff cases.
- **No new runtime dependencies** without a design note in
  `docs/design-decisions.md`. The zero-dependency core is a feature.
- **Errors are actionable.** Every exception should name what failed and what to do
  next (`hint=`). Compare `CacheMissError` in `src/tapewright/errors.py`.
- **Security-relevant code needs adversarial tests.** Anything touching file paths,
  redaction, or request construction gets tests that try to break it.
- **Type hints everywhere.** `mypy --strict` must pass.

## Local checks (what CI runs)

```bash
ruff format --check src tests examples
ruff check src tests examples
mypy
pytest -q --cov=tapewright --cov-fail-under=80
python -m build
```

## Commits and pull requests

- Conventional-ish subjects (`fix:`, `feat:`, `docs:`, `test:`) with a body that
  explains *why*, not just what.
- One logical change per pull request. Refactors separate from behaviour changes.
- Update `CHANGELOG.md` under `## [Unreleased]` for user-visible changes.
- If you change the cassette format, bump `SCHEMA_VERSION` and document the
  migration.

## Reporting bugs

Please include:

- `tapewright --version`, Python version, OS.
- The mode you were running (`TAPEWRIGHT_MODE`).
- A minimal reproduction. If it involves a cassette, run
  `tapewright lint your.tape.json` first and scrub anything sensitive with
  `tapewright scrub` — never paste a real API key into an issue.

## Security issues

Do not open a public issue. See [SECURITY.md](SECURITY.md).

## Good first issues

Labelled `good first issue`. Good candidates:

- An adapter for `xai-sdk` (gRPC) that funnels calls through a `Transport`.
- `tapewright diff` between two cassettes.
- Cost summary from recorded `usage` blocks.

## Code of conduct

Participation is covered by [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
