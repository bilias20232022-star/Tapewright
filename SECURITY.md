# Security policy

## Supported versions

| Version | Supported |
|---|---|
| 0.2.x   | Yes (0.2.3 is the current release) |
| 0.1.x   | Yes       |

## Reporting a vulnerability

Please **do not** open a public issue for a security problem. Use GitHub's
[private vulnerability reporting](https://github.com/bilias20232022-star/Tapewright/security/advisories/new)
or email the maintainer listed on the repository profile.

Include: affected version, a description, reproduction steps, and the impact you
believe it has. I aim to respond within 72 hours and to ship a fix or a
mitigation plan within 14 days for confirmed issues.

## Threat model

`tapewright` sits between application code and the Grok API, and it writes files
that people commit. The assets worth protecting:

1. **API credentials** (`XAI_API_KEY`, bearer headers).
2. **Model output**, which is untrusted input that can contain prompt injections.
3. **The user's working tree**, which `grok.fix()` optionally modifies.
4. **Committed cassettes**, which may contain fragments of prompts and code.

### What is defended

| Risk | Mitigation |
|---|---|
| Secrets in cassettes | Key-name masking (`api_key`, `authorization`, …) plus regex scrubbing on write *and* on read; `tapewright lint` re-scans in CI |
| Secrets in logs/errors | Request bodies are never logged; API key errors name the variable, never the value |
| Path traversal from a model-authored diff | `unidiff.py` rejects `..`, absolute paths, Windows-style separators, and anything resolving outside the workspace |
| Repository takeover via a diff | Any path component named `.git`, `.hg`, `.svn`, `.bzr` or `.jj` (any case), and `.gitmodules`, is refused before anything is written — no `core.fsmonitor`, no hooks, no worktree `gitdir` rewrite |
| Symlink attacks | Any patch target that is a symlink is refused before resolution |
| Mode/rename/binary smuggling | Patches containing `old mode`, `rename from`, `Binary files`, … are rejected outright |
| Partial writes | All outputs are staged before the first replacement; a failure mid-list restores earlier files from backups. Parse-time failures write nothing. A power loss mid-commit is not covered (no journal/fsync) |
| Forged recordings | Cassettes carry a SHA-256 checksum over the body; hand edits fail to load |
| Accidental spend in CI | `replay` is the default mode; `tapewright.blocked` makes any network call fail the test |

### What is explicitly out of scope

- A compromised `api.x.ai` endpoint or a malicious proxy you configure yourself.
- Secrets you paste into **prompts**. Those are stored in the cassette by design;
  treat cassette files as you would treat logs.
- Model output that is *plausible but wrong*. `tapewright` pins behaviour; it does
  not judge correctness of the recorded answer.

### Secure defaults

- Mode defaults to `replay`; the recorder never runs unless you ask for it.
- `store: false` on recorded requests, so server-side retention is not relied upon.
- No telemetry, no outbound calls other than the one you configure.

## Automated scanning

CI runs `pip-audit` against the resolved dependency set on every push and pull
request, and Dependabot watches both Python packages and the actions used by the
workflows. Committed cassettes are re-scanned for secrets by `tapewright lint`.

Static analysis (CodeQL) is **not** currently running. The workflow cannot succeed
until code scanning is enabled in the repository settings, which requires admin
permission — see the note in this repository's settings rather than assuming the
absence of findings means the code was analysed. Once code scanning is enabled,
the workflow can be restored from the v0.1.0 tag.

## Dependencies

The core has zero runtime dependencies. `httpx` (optional, `[live]`) and the
`[dev]` extras are pinned to minimum versions and monitored by Dependabot and
`pip-audit` in CI.
