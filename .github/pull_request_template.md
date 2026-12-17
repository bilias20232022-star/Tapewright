## What and why

<!-- One paragraph. What changes, and what problem it solves. Link the issue. -->

Closes #

## How it was verified

<!-- Commands you ran. Paste the output, not a summary of it. -->

```bash
pytest -q
ruff check src tests examples && ruff format --check src tests examples
mypy
```

## Checklist

- [ ] Added or updated tests that fail without this change
- [ ] `ruff`, `mypy --strict`, and `pytest` all pass locally
- [ ] No new runtime dependency (or: justified in `docs/design-decisions.md`)
- [ ] Updated `CHANGELOG.md` under `## [Unreleased]` (user-visible changes only)
- [ ] Docs updated if behaviour or configuration changed
- [ ] No secrets, real API keys, or unscrubbed cassettes in the diff
- [ ] If this touches paths, redaction, or request building: considered the
      adversarial case and covered it with a test

## Notes for the reviewer

<!-- Anything you are unsure about, or would like a second opinion on. -->
