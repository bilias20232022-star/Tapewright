"""SEC-1: HTTP Basic credentials.

The audited commit had no Basic-auth detector. A dict value under a recognised
header *name* was masked by the structural layer, and nothing else was: a Basic
credential embedded in a string, a serialized payload, a custom header or a
diagnostic message passed through untouched.

The risk of "fixing" this badly is symmetric. A detector that fires on any base64
turns every hash, id and digest into a finding and gets switched off; a detector
that misses the string shapes leaves the leak. So every test here asserts the
*narrow* property: base64 that decodes to ``user:password`` in a ``Basic``
context is a credential, and nothing else is.
"""

from __future__ import annotations

import base64

import pytest

from tapewright.config import Config
from tapewright.core import Tapewright, redaction_analysis
from tapewright.errors import ReplayKeyRequiredError

USERPASS = base64.b64encode(b"alice:s3cret-pw").decode()
NO_COLON = base64.b64encode(b"no-colon-here").decode()
HASH = "5d41402abc4b2a76b9719d911017c592"


@pytest.fixture
def redactor():
    return Config.from_env().redactor()


def masked(redactor, text: str) -> tuple[str, list[str]]:
    out, transformations = redactor.redact_with_metadata(text)
    return str(out), [item.kind for item in transformations]


# ---------------------------------------------------------------------------
# Detection
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        f"Authorization: Basic {USERPASS}",
        f"Proxy-Authorization: Basic {USERPASS}",
        f"authorization: basic {USERPASS}",
        f"AUTHORIZATION: BASIC {USERPASS}",
        f"Basic    {USERPASS}",
        f"X-Custom-Auth: Basic {USERPASS}",
        f'{{"headers": {{"authorization": "Basic {USERPASS}"}}}}',
        f"-H 'Authorization: Basic {USERPASS}'",
    ],
)
def test_a_basic_credential_is_masked_wherever_it_appears(redactor, text: str) -> None:
    out, kinds = masked(redactor, text)
    assert USERPASS not in out, "the base64 payload reached the output"
    assert "basic" in kinds
    assert "[REDACTED]" in out
    # The scheme token survives, so the record still shows auth happened.
    assert "basic" in out.lower()


def test_the_decoded_password_never_appears(redactor) -> None:
    out, _ = masked(redactor, f"Authorization: Basic {USERPASS}")
    assert "s3cret-pw" not in out
    assert "alice" not in out


# ---------------------------------------------------------------------------
# Narrowness: things that must NOT be treated as credentials
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "please use Basic authentication here",
        "the Basic plan includes 100 requests",
        f"sha256 {HASH}",
        f"etag: {HASH}",
        f"digest {NO_COLON}",
        "ZmlsZQ==",  # base64 of "file", no scheme, no colon
        "Basic not_base64_at_all!!",
        "Basic",  # scheme with no payload
        "basically irrelevant",
    ],
)
def test_non_credentials_are_left_alone(redactor, text: str) -> None:
    out, kinds = masked(redactor, text)
    assert out == text, "an ordinary string was rewritten"
    assert "basic" not in kinds


def test_a_base64_blob_that_is_not_user_pass_is_not_masked(redactor) -> None:
    """Decoding successfully is not the test; decoding to user:password is."""
    out, kinds = masked(redactor, f"Authorization: Basic {NO_COLON}")
    assert NO_COLON in out
    assert "basic" not in kinds


def test_invalid_base64_is_not_masked(redactor) -> None:
    out, _ = masked(redactor, "Authorization: Basic abc")
    assert "abc" in out


def test_non_utf8_payload_is_not_masked(redactor) -> None:
    payload = base64.b64encode(b"\xff\xfe:\x00").decode()
    out, _ = masked(redactor, f"Authorization: Basic {payload}")
    assert payload in out


def test_an_empty_username_is_not_a_credential(redactor) -> None:
    payload = base64.b64encode(b":password").decode()
    out, _ = masked(redactor, f"Authorization: Basic {payload}")
    assert payload in out


def test_an_empty_password_is_a_credential(redactor) -> None:
    """``user:`` is legal in RFC 7617 and must still be masked."""
    payload = base64.b64encode(b"user:").decode()
    out, kinds = masked(redactor, f"Authorization: Basic {payload}")
    assert payload not in out
    assert "basic" in kinds


def test_a_password_containing_colons_is_a_credential(redactor) -> None:
    payload = base64.b64encode(b"user:pa:ss:word").decode()
    out, kinds = masked(redactor, f"Authorization: Basic {payload}")
    assert payload not in out
    assert "basic" in kinds


def test_url_safe_base64_is_accepted(redactor) -> None:
    payload = base64.urlsafe_b64encode(b"us?er:pa/ss").decode().rstrip("=")
    out, kinds = masked(redactor, f"Authorization: Basic {payload}")
    assert payload not in out
    assert "basic" in kinds


def test_missing_padding_is_accepted(redactor) -> None:
    """RFC 4648 §3.2: some clients omit the '=' tail."""
    payload = base64.b64encode(b"user:pw").decode().rstrip("=")
    out, kinds = masked(redactor, f"Authorization: Basic {payload}")
    assert payload not in out
    assert "basic" in kinds


def test_non_ascii_credentials_are_masked(redactor) -> None:
    payload = base64.b64encode("ülrich:pässwörd".encode()).decode()
    out, kinds = masked(redactor, f"Authorization: Basic {payload}")
    assert payload not in out
    assert "basic" in kinds


# ---------------------------------------------------------------------------
# End to end: record, persist, lint, scrub, exception
# ---------------------------------------------------------------------------


def test_a_basic_credential_never_reaches_the_cassette(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("TAPEWRIGHT_REPLAY_KEY", "basic-auth-test-key-0123456789")
    tape = Tapewright("t", config=Config(dir=tmp_path, mode="record"))
    tape.record(
        request={"path": "/x", "headers": f"Authorization: Basic {USERPASS}"},
        response_body={"ok": True},
    )
    tape.commit()
    text = (tmp_path / "t.tape.json").read_text(encoding="utf-8")
    assert USERPASS not in text
    assert "[REDACTED]" in text


def test_lint_reports_a_basic_credential_without_quoting_it(tmp_path, capsys) -> None:
    import json

    from tapewright.cli import main
    from tapewright.core import _FORMAT, checksum, fingerprint

    redactor = Config.from_env().redactor()
    request = {"path": "/x", "note": f"Authorization: Basic {USERPASS}"}
    stored = redactor.value(request)
    key = fingerprint(stored, [{}])
    body = {
        "meta": {"provenance": {"api": "https://h"}},
        "interactions": [
            {
                "cache_key": key,
                "request": request,  # unmasked, as a hand-edited file would be
                "response": {"status": 200, "headers": {}, "body": {}},
            }
        ],
    }
    path = tmp_path / "t.tape.json"
    path.write_text(
        json.dumps(
            {"format": _FORMAT, "schema_version": 1, "checksum": checksum(body), "body": body}
        ),
        encoding="utf-8",
    )
    assert main(["lint", str(path)]) == 1
    captured = capsys.readouterr()
    assert USERPASS not in captured.out + captured.err


def test_a_basic_credential_is_load_bearing_for_identity(tmp_path, monkeypatch) -> None:
    """A credential inside a request value makes the unkeyed key ambiguous."""
    monkeypatch.delenv("TAPEWRIGHT_REPLAY_KEY", raising=False)
    redactor = Config.from_env().redactor()
    analysis = redaction_analysis({"auth": f"Basic {USERPASS}"}, redactor)
    assert analysis.verdict.blocks_unkeyed is True

    tape = Tapewright("t", config=Config(dir=tmp_path, mode="record"))
    with pytest.raises(ReplayKeyRequiredError):
        tape.record(
            request={"path": "/x", "note": f"Authorization: Basic {USERPASS}"},
            response_body={"ok": True},
        )
    assert not (tmp_path / "t.tape.json").exists()


def test_a_basic_credential_in_an_exception_is_redacted(tmp_path, monkeypatch) -> None:
    from tapewright.tools import ToolLedger

    monkeypatch.setenv("TAPEWRIGHT_REPLAY_KEY", "basic-auth-test-key-0123456789")
    redactor = Config.from_env().redactor()
    ledger = ToolLedger("live", redactor=redactor.value)

    def body() -> str:
        raise RuntimeError(f"401 for Authorization: Basic {USERPASS}")

    with pytest.raises(RuntimeError):
        ledger.call("t", {}, body)
    recorded = ledger.entries()[0]
    assert USERPASS not in str(recorded.error)
    assert "401" in str(recorded.error), "the useful part of the diagnostic must survive"
