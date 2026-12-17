# Project identity: package `tapewright`, repository `Tapewright`

`import tapewright` is the product name, and the GitHub repository now carries the
same name. The repository was previously called `My-Project`; the old URL still
works because GitHub redirects it to the new one, but every live link in this
repository points at `Tapewright`.

## The current state

| Thing | Value | Notes |
| --- | --- | --- |
| PyPI distribution name | `tapewright` | Target distribution; the `release` workflow publishes from a `v*` tag; the project page is authoritative for what is currently uploaded |
| Import namespace | `tapewright` | `src/tapewright/` |
| CLI entry point | `tapewright` | `[project.scripts]` |
| GitHub repository | `bilias20232022-star/Tapewright` | public |
| Former repository name | `bilias20232022-star/My-Project` | redirects to `Tapewright`; both URLs resolve to the same `HEAD` |
| Consequence | none for readers | clone commands, badge, and project URLs all use `Tapewright` |

## PyPI: availability, ownership, and publication are different facts

When this release was prepared, `https://pypi.org/pypi/tapewright/json` returned
`404 {"message": "Not Found"}` and `https://pypi.org/simple/tapewright/` also
returned 404. Those responses establish one thing: at that moment there was no
project page and no uploaded file. They do not establish that the name will stay
available, and they say nothing about who is entitled to register it.

A production attempt followed on 2026-12-15. The release workflow built and
verified the `0.2.2` artifacts, then the publish job failed before any file was
accepted. A project record now exists — the simple index returns HTTP 200 — but
it has no release files; `/pypi/tapewright/json` and
`/pypi/tapewright/0.2.2/json` still return 404. An empty project record is not a
release, and the presence of a project row is not evidence of publication.

The defect that caused the failure was diagnosed, fixed and hardened in
commit `43f93f1`, merged into this branch as `4d83b76` and into `main` as
pull request #14. The change adds behavioural tests that execute the publish
job's isolation step. The fix does not publish anything by itself: the
`v0.2.2` tag still points at the earlier commit whose workflow file lacks it,
so the release remains unpublished. See
`docs/release/0.2.2-release-report.md` §J.8.

Publication status is three separate facts, and none can be inferred from
another:

- **Whether a project page exists.** A 404 is consistent with no project; a 200
  means one exists. A 403 or a 5xx is a different condition — authentication,
  rate limiting, or an outage — and is never read as absence.
- **Whether a release file has been uploaded.** A project can exist without a
  release, and a version URL can 404 while the project page exists.
- **Who owns the project.** Ownership is established by PyPI account
  registration; it cannot be inferred from a URL, a repository name, or a
  pending publisher.

A Trusted Publisher can be configured as a *pending* publisher before the
project exists. PyPI documents that the first successful upload through it
creates the project and converts the pending publisher into a normal one; this
is the mechanism the `release` workflow uses. A pending publisher does not
reserve the name and creates nothing by itself — if another account registers
`tapewright` first, the pending publisher is invalidated. The repository
therefore does not claim to own the name, and nothing in this document should be
read as such a claim.

The `release` workflow builds and verifies the distribution, then uploads it
through the `pypi` environment using OIDC Trusted Publishing with no long-lived
token.

## Update: `0.2.3` published (2026-12-17)

The facts above record the state as it stood during the failed `v0.2.2` attempt;
they are kept unchanged as the history they are. On 2026-12-17 the `v0.2.3` tag
triggered the same `release` workflow and the publish job succeeded. PyPI now
serves `tapewright 0.2.3` (wheel and sdist) from
<https://pypi.org/project/tapewright/0.2.3/>, and `/pypi/tapewright/json`
returns 200 with `0.2.3` as the only release. The upload used the same Trusted
Publishing mechanism; PyPI's publish attestations record the publisher identity
as GitHub, repository `bilias20232022-star/Tapewright`, workflow `release.yml`,
environment `pypi`. `pip install tapewright` is now the supported install path;
the source checkout remains for contributors.

## The rename

The repository was renamed from `My-Project` to `Tapewright`. GitHub redirects
the old URL (`https://github.com/bilias20232022-star/My-Project`), and
`git ls-remote` against either URL returns the same `HEAD` commit. The rename was
done because the product name and the repository name had drifted apart; the
redirect keeps old links and existing clones working.

Live references were updated to the new name:

- the CI badge and every `git clone` command in `README.md`;
- `CONTRIBUTING.md`;
- the private-advisory link in `SECURITY.md` and the issue-template contact link;
- the four `[project.urls]` entries in `pyproject.toml` (the `Documentation` entry
  links the `docs` directory with `/tree/main/docs`, not a file-style `blob`
  URL);
- the package docstring in `src/tapewright/__init__.py`.

`tests/test_docs.py::test_no_stale_repository_urls` scans those live files and
fails if any GitHub URL drifts to another repository.

Historical audit reports under `docs/audit/` (and the 0.2.1 findings and
remediation reports) intentionally keep the URLs and branch names that were
current when they were written. They are dated evidence, not a link target;
rewriting them would falsify the record of what was observed at the time.

## Verifying the claims yourself

```bash
curl -s -o /dev/null -w '%{http_code}\n' https://github.com/bilias20232022-star/Tapewright
curl -s -o /dev/null -w '%{http_code}\n' https://github.com/bilias20232022-star/Tapewright/tree/main/docs
curl -s -o /dev/null -w '%{http_code}\n' https://pypi.org/pypi/tapewright/json
```

The first two should return `200`. The PyPI request returns `200` once a project
exists and `404` while it does not; record which state applies at the moment you
check rather than treating either code as a permanent property of the name.
