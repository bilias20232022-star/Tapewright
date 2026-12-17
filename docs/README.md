# Documentation index

`tapewright` — deterministic, offline, CI-safe tests for Grok agents.
Package: <https://pypi.org/project/tapewright/> · Repository:
<https://github.com/bilias20232022-star/Tapewright>

## User guides

- [Tool replay](tool-replay.md) — `ToolLedger` record/replay semantics.
- [SDK integration](sdk-integration.md) — Grok and OpenAI SDK adapters.
- [Behaviour diff](behaviour-diff.md) — comparing agent behaviour across runs.
- [Architecture](architecture.md) — how the pieces fit together.

## Reference

- [Security](security.md) — threat model, redaction, integrity.
- [Design notes](design/) — cassette recovery, replay fingerprints.
- [Design decisions](design-decisions.md) — the "why" behind the API.
- [Decision records](decisions/) — numbered ADRs.

## Examples

- [`examples/`](../examples/) — runnable recipes, including a fully offline demo
  (`examples/03_offline_demo.py`) that needs no API key.

## Development and contribution

- [Contributing](../CONTRIBUTING.md) — setup, test commands, review bar.
- [Code of conduct](../CODE_OF_CONDUCT.md) · [Security policy](../SECURITY.md)
- [Maintenance records](maintenance/) — repository upkeep reports.

## Release history and evidence

- [Release notes](release-notes-0.2.3.md) — current release (also on the
  [GitHub Release](https://github.com/bilias20232022-star/Tapewright/releases/tag/v0.2.3)).
- [Release records](release/) — readiness, release reports, publication record.
- [Audit records](audit/) — dated security and release-engineering audits
  (historical evidence; kept verbatim).
- [Review records](review/) — release review notes.
- [Identity](identity.md) — repository/package naming and publication facts.
- [Branch governance](branch-governance.md) — historical remediation branch map.
