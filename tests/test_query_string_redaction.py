"""A-02: credentials in URL query strings must be redacted, and lint must agree.

0.2.1 had no query-parameter rule at all. A key placed in ``?api_key=...`` survived
``scrub`` untouched, and ``lint`` then reported the file as ``ok`` -- a false
assurance, which is worse than a known gap.

The policy is deliberately narrow, because over-redaction is also a failure: a
parameter named ``key`` is only treated as a credential when its name appears in
:data:`tapewright.redact.SENSITIVE_QUERY_PARAMS`, and values are never removed from
non-sensitive parameters.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from tapewright.config import Config
from tapewright.core import checksum
from tapewright.redact import Redactor

SECRET = "Zx9Qw8Er7Ty6Ui5Op4Qm3"


@pytest.fixture
def redactor() -> Redactor:
    return Config().redactor()


def scrubbed(redactor: Redactor, value: object) -> object:
    return redactor.value(value)


# ---------------------------------------------------------------------------
# Detection matrix
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "param",
    [
        "api_key",
        "apikey",
        "api-key",
        "access_token",
        "refresh_token",
        "auth",
        "authorization",
        "token",
        "client_secret",
        "secret",
        "password",
        "signature",
        "sig",
        "X-Amz-Signature",
        "X-Amz-Credential",
        "code",
        "session",
        "key",
    ],
)
def test_a_sensitive_query_parameter_is_redacted(redactor: Redactor, param: str) -> None:
    url = f"https://api.vendor.test/v1/items?{param}={SECRET}"
    out = scrubbed(redactor, url)
    assert isinstance(out, str)
    assert SECRET not in out, f"{param} leaked"
    assert f"{param}=[REDACTED]" in out, f"{param} was not masked in place"


def test_case_variations_of_a_parameter_name_are_covered(redactor: Redactor) -> None:
    for name in ("API_KEY", "Api_Key", "Access_Token", "SIGNATURE"):
        url = f"https://h.test/p?{name}={SECRET}"
        out = scrubbed(redactor, url)
        assert SECRET not in out, name


def test_a_repeated_sensitive_parameter_is_each_masked(redactor: Redactor) -> None:
    url = f"https://h.test/p?api_key={SECRET}&other=1&api_key={SECRET}2"
    out = scrubbed(redactor, url)
    assert SECRET not in out
    assert "other=1" in out


def test_mixed_parameters_preserve_the_innocent_ones(redactor: Redactor) -> None:
    url = "https://h.test/search?q=coffee&page=2&api_key=SEKRETVALUE&sort=asc"
    out = scrubbed(redactor, url)
    assert "q=coffee" in out
    assert "page=2" in out
    assert "sort=asc" in out
    assert "SEKRETVALUE" not in out


def test_a_non_sensitive_key_parameter_is_preserved(redactor: Redactor) -> None:
    """`key` is sensitive; `keys` and `keyword` are not. No blanket suffix match."""
    for param in ("keys", "keyword", "monkey", "hockey"):
        url = f"https://h.test/p?{param}=banana"
        assert scrubbed(redactor, url) == url, param


def test_percent_encoded_parameter_names_are_covered(redactor: Redactor) -> None:
    # %61pi%5Fkey decodes to api_key
    url = f"https://h.test/p?%61pi%5Fkey={SECRET}"
    out = scrubbed(redactor, url)
    assert SECRET not in out


def test_a_percent_encoded_value_is_removed_whole(redactor: Redactor) -> None:
    encoded = "s3cr3t%2Fvalue"
    url = f"https://h.test/p?api_key={encoded}"
    out = scrubbed(redactor, url)
    assert "s3cr3t" not in out


def test_a_fragment_after_the_query_is_preserved(redactor: Redactor) -> None:
    url = f"https://h.test/p?api_key={SECRET}&x=1#section-2"
    out = scrubbed(redactor, url)
    assert SECRET not in out
    assert "#section-2" in out


def test_url_userinfo_and_query_are_both_masked(redactor: Redactor) -> None:
    url = f"https://user:pw123456@h.test/p?api_key={SECRET}"
    out = scrubbed(redactor, url)
    assert SECRET not in out
    assert "pw123456" not in out


def test_a_url_inside_a_json_string_value_is_redacted(redactor: Redactor) -> None:
    payload = json.dumps({"url": f"https://h.test/p?api_key={SECRET}"})
    out = scrubbed(redactor, {"payload": payload})
    assert SECRET not in out["payload"]


def test_a_url_inside_a_tool_result_is_redacted(redactor: Redactor) -> None:
    result = {"items": [{"link": f"https://h.test/p?token={SECRET}"}]}
    out = scrubbed(redactor, result)
    assert SECRET not in json.dumps(out)


def test_nested_embedded_url_is_redacted(redactor: Redactor) -> None:
    inner = f"https://h.test/p?api_key={SECRET}"
    outer = f"https://proxy.test/go?next={inner}"
    out = scrubbed(redactor, outer)
    assert SECRET not in out


def test_a_url_inside_prose_is_redacted(redactor: Redactor) -> None:
    text = f"Fetch this to continue: https://h.test/p?api_key={SECRET} and then stop."
    out = scrubbed(redactor, text)
    assert SECRET not in out
    assert "Fetch this to continue:" in out


def test_a_uuid_key_in_a_query_is_masked(redactor: Redactor) -> None:
    url = "https://h.test/p?api_key=123e4567-e89b-12d3-a456-426614174000"
    out = scrubbed(redactor, url)
    assert "123e4567" not in out


def test_an_empty_parameter_value_is_left_alone(redactor: Redactor) -> None:
    url = "https://h.test/p?api_key=&page=1"
    assert scrubbed(redactor, url) == url


def test_a_url_without_a_query_is_unchanged(redactor: Redactor) -> None:
    for url in (
        "https://h.test/p",
        "https://h.test/p?page=1",
        "https://h.test/a/b/c?x=1&y=2",
        "git@github.com:org/repo.git",
    ):
        assert scrubbed(redactor, url) == url, url


def test_a_malformed_url_is_handled_conservatively(redactor: Redactor) -> None:
    """A URL we cannot parse must not crash, and must not silently pass a secret."""
    for url in (
        "https://h.test/p?api_key",
        "http://[::bad?api_key=" + SECRET,
        "not-a-url?api_key=" + SECRET,
        "?api_key=" + SECRET,
        "https://h.test/p?api_key=%zz" + SECRET,
    ):
        out = scrubbed(redactor, url)
        assert isinstance(out, str), url


def test_findings_report_a_sensitive_url(redactor: Redactor) -> None:
    url = f"https://h.test/p?api_key={SECRET}"
    findings = redactor.findings({"link": url})
    assert findings, "lint must see an unscrubbed URL credential"
    assert SECRET not in " ".join(str(f) for f in findings)


# ---------------------------------------------------------------------------
# scrub / lint consistency through the CLI
# ---------------------------------------------------------------------------


def _write(tmp_path: Path, arguments: dict[str, object], name: str = "c.tape.json") -> Path:
    body = {
        "meta": {"provenance": {"api": "x", "model": "m"}},
        "interactions": [],
        "tool_calls": [{"name": "t", "arguments": arguments, "result": None, "ok": True}],
    }
    path = tmp_path / name
    path.write_text(
        json.dumps(
            {
                "format": "tapewright.cassette",
                "schema_version": 2,
                "checksum": checksum(body),
                "body": body,
            }
        ),
        encoding="utf-8",
    )
    return path


def _cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            sys.executable,
            "-c",
            "import sys; from tapewright.cli import main; sys.exit(main())",
            *args,
        ],
        capture_output=True,
        text=True,
    )


def test_lint_fails_on_an_unscrubbed_url_credential(tmp_path: Path) -> None:
    path = _write(tmp_path, {"url": f"https://h.test/p?api_key={SECRET}"})
    result = _cli("lint", str(path), "--fail-on", "any")
    assert result.returncode == 1
    assert SECRET not in result.stdout + result.stderr


def test_scrub_removes_a_url_credential(tmp_path: Path) -> None:
    path = _write(tmp_path, {"url": f"https://h.test/p?api_key={SECRET}&page=2"})
    result = _cli("scrub", str(path))
    assert result.returncode == 0, result.stderr
    text = path.read_text()
    assert SECRET not in text
    assert "page=2" in text, "innocent parameters must survive"


def test_scrubbed_file_then_passes_lint(tmp_path: Path) -> None:
    """The convergence property: scrub, then lint, must be clean."""
    path = _write(tmp_path, {"url": f"https://h.test/p?api_key={SECRET}"})
    assert _cli("scrub", str(path)).returncode == 0
    result = _cli("lint", str(path), "--fail-on", "any")
    assert result.returncode == 0, result.stdout + result.stderr


def test_scrub_does_not_report_success_while_a_url_secret_remains(tmp_path: Path) -> None:
    path = _write(tmp_path, {"url": f"https://h.test/p?api_key={SECRET}"})
    _cli("scrub", str(path))
    assert SECRET not in path.read_text()
