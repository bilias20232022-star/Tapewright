"""A-01: no diagnostic may reveal any part of a detected secret.

The 0.2.1 ``_preview`` leaked the first two and last two characters of any value
between 7 and 32 characters long. The old regression test used fixtures outside
that range, so it passed while the leak was live. These tests assert the strong
property instead: *no substring of the secret* appears anywhere in the output of a
finding, at any length.

Deliberately excluded from the "not leaked" assertion:

* ``Finding.kind``, which carries a JSON *path* (``sensitive key .api_key``). Paths
  are metadata, never values.
* a shape label such as ``sk-*`` -- a vendor prefix is a published, non-secret
  property of the issuer, and the policy is documented in ``docs/security.md``.
  The tests below assert only that no *value* character sequence survives.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from tapewright.config import Config
from tapewright.redact import Redactor, _shape

MASK = "[REDACTED]"

# Every length the old code treated differently, plus boundaries either side.
LENGTHS = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 16, 20, 24, 31, 32, 33, 40, 64, 200]


def secret_of_length(n: int) -> str:
    """A value with no recognisable vendor prefix and no separators."""
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
    return "".join(alphabet[i % len(alphabet)] for i in range(n))


@pytest.fixture
def redactor() -> Redactor:
    return Config().redactor()


# ---------------------------------------------------------------------------
# The finding text itself
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("length", LENGTHS)
def test_a_finding_reveals_no_part_of_a_opaque_value(redactor: Redactor, length: int) -> None:
    """The value sits under a sensitive key, so it is found structurally."""
    secret = secret_of_length(length)
    findings = redactor.findings({"api_key": secret})
    assert findings, "the value should have been detected"

    rendered = " ".join(str(f) for f in findings)
    # Compare windows rather than the whole value: a 1-3 character value (``a``,
    # ``ab``) is a substring of the report's own words purely by coincidence.
    if length >= 4:
        assert secret not in rendered
        for start in range(0, length - 3):
            window = secret[start : start + 4]
            assert window not in rendered, f"leaked {window!r} from a {length}-char value"
    # The report must still say how long the value was, for triage.
    assert f"<{length} chars" in rendered


#: A `sk-` value must carry at least 20 trailing characters to match the pattern
#: (see ``redact.PREFIX_PATTERNS``); shorter strings are not secrets and are not
#: findings, which is correct behaviour rather than a leak.
PATTERN_LENGTHS = [n for n in LENGTHS if n >= 20]


@pytest.mark.parametrize("length", PATTERN_LENGTHS)
def test_a_finding_reveals_no_part_of_a_pattern_matched_value(
    redactor: Redactor, length: int
) -> None:
    """The same, where the value is detected by a pattern rather than a key."""
    tail = secret_of_length(length)
    secret = "sk-proj-" + tail
    findings = redactor.findings({"note": f"the key is {secret} here"})
    assert findings

    rendered = " ".join(str(f) for f in findings)
    assert secret not in rendered
    for start in range(0, length - 3):
        window = tail[start : start + 4]
        assert window not in rendered, f"leaked {window!r}"


def test_no_first_or_last_characters_survive_at_the_old_boundary(redactor: Redactor) -> None:
    """The specific regression: length 7 exposed 4 of 7 characters."""
    secret = "abcdefg"
    rendered = str(redactor.findings({"api_key": secret})[0])
    assert rendered[:2] != secret[:2]
    assert rendered[-2:] != secret[-2:]
    assert "abc" not in rendered
    assert "efg" not in rendered


def test_shape_reports_only_a_published_prefix() -> None:
    """A shape label may name the issuer; it may never contain the value."""
    assert _shape("sk-proj-" + "Q" * 30) == "sk-proj-*"
    assert _shape("ghp_" + "Q" * 36) == "ghp_*"
    # A value with no known issuer prefix has no shape to report, and the empty
    # string is the signal for "say nothing" -- there is no partial fallback.
    assert _shape("Q" * 40) == ""
    # A long first segment is a value, not a prefix.
    assert _shape("averylongsegment-without-a-short-prefix") == ""


@pytest.mark.parametrize("length", LENGTHS)
def test_shape_never_contains_the_value(redactor: Redactor, length: int) -> None:
    secret = secret_of_length(length)
    rendered = " ".join(str(f) for f in redactor.findings({"api_key": secret}))
    if len(secret) >= 4:
        for start in range(0, length - 3):
            assert secret[start : start + 4] not in rendered


def test_a_unicode_value_is_not_partially_revealed(redactor: Redactor) -> None:
    secret = "пароль-СуперСекрет-Ω"
    rendered = " ".join(str(f) for f in redactor.findings({"api_key": secret}))
    assert secret not in rendered
    for chunk in ("пароль", "Супер", "Секрет", "Ω"):
        assert chunk not in rendered


def test_a_url_encoded_value_is_not_partially_revealed(redactor: Redactor) -> None:
    secret = "s3cr3t%2Fvalue%3Dwith%20encodings"
    rendered = " ".join(str(f) for f in redactor.findings({"api_key": secret}))
    assert "s3cr3t" not in rendered
    assert "encodings" not in rendered


def test_a_multiline_value_is_not_partially_revealed(redactor: Redactor) -> None:
    secret = "first-line-of-secret\nsecond-line-of-secret"
    rendered = " ".join(str(f) for f in redactor.findings({"api_key": secret}))
    assert "first-line" not in rendered
    assert "second-line" not in rendered


# ---------------------------------------------------------------------------
# Every output channel
# ---------------------------------------------------------------------------


def _write_cassette(tmp_path: Path, values: dict[str, str]) -> Path:
    from tapewright.core import checksum

    body = {
        "meta": {"provenance": {"api": "x", "model": "m"}},
        "interactions": [],
        "tool_calls": [{"name": "t", "arguments": dict(values), "result": None, "ok": True}],
    }
    document = {
        "format": "tapewright.cassette",
        "schema_version": 2,
        "checksum": checksum(body),
        "body": body,
    }
    path = tmp_path / "c.tape.json"
    path.write_text(json.dumps(document), encoding="utf-8")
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


@pytest.mark.parametrize("command", ["scrub", "lint"])
@pytest.mark.parametrize("length", [7, 10, 20, 32])
def test_cli_output_contains_no_part_of_the_secret(
    tmp_path: Path, command: str, length: int
) -> None:
    secret = secret_of_length(length)
    path = _write_cassette(tmp_path, {"api_key": secret})
    result = _cli(command, str(path))
    output = result.stdout + result.stderr
    assert secret not in output
    for start in range(0, length - 3):
        assert secret[start : start + 4] not in output, f"{command} leaked a window"


@pytest.mark.parametrize("command", ["scrub", "lint"])
def test_cli_output_reports_the_field_without_the_value(tmp_path: Path, command: str) -> None:
    secret = "abcdefghijklmnop"
    path = _write_cassette(tmp_path, {"api_key": secret})
    result = _cli(command, str(path))
    output = result.stdout + result.stderr
    assert "api_key" in output, "the report must still locate the problem"
    assert secret not in output


def test_scrub_does_not_leak_via_stderr_after_a_failed_scan(tmp_path: Path) -> None:
    """A partially scrubbed file makes scrub print remaining findings to stderr."""
    from tapewright.core import checksum

    secret = "abcdefghijkl"
    body = {
        "meta": {"provenance": {"api": "x", "model": "m"}, "plugin": {"api_key": secret}},
        "interactions": [],
        "tool_calls": [],
    }
    path = tmp_path / "d.tape.json"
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
    result = _cli("scrub", str(path))
    assert secret not in result.stdout + result.stderr


def test_a_finding_is_still_distinguishable_enough_to_act_on(redactor: Redactor) -> None:
    """Stripping the value must not make the report useless.

    Two distinct findings in the same body must still be told apart by their path.
    """
    findings = redactor.findings({"a": {"api_key": "one"}, "b": {"api_key": "two"}})
    kinds = {f.kind for f in findings}
    assert len(kinds) == 2
    assert any(".a." in k for k in kinds)
    assert any(".b." in k for k in kinds)
