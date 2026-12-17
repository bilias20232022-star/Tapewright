"""Phase 4.7 Scenarios B and C: credential identity, keyed and unkeyed.

Phase 4.6 reproduced a direct cross-tenant replay: a cassette recorded for
``Authorization: Bearer alice-token`` served its response to
``Authorization: Bearer bob-token``. The mechanism was
``_UNKEYABLE_HEADERS = CREDENTIAL_HEADERS`` plus a ``continue`` — the header was
*silently skipped*, which is a claim that it cannot distinguish requests.

These tests pin the replacement contract:

* unkeyed: a credential-bearing request refuses **before** the cassette is written
  and before a replay consumes anything;
* keyed: the credential is folded into the fingerprint as an HMAC'd component, so
  two credentials produce two identities and neither can be served the other's
  response;
* ordinary requests stay key-free.
"""

from __future__ import annotations

import base64
import http.server
import json
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from tapewright.config import Config
from tapewright.core import Tapewright, request_key
from tapewright.errors import CacheMissError, ReplayKeyRequiredError
from tapewright.identity import request_identity

httpx = pytest.importorskip("httpx")

from tapewright.httpx_adapter import HttpxRecorder  # noqa: E402

KEY = "phase47-credential-identity-key-0123456789"

CREDENTIAL_HEADERS = [
    "Authorization",
    "Proxy-Authorization",
    "Cookie",
    "X-Api-Key",
    "X-Auth-Token",
    "X-Amz-Security-Token",
]


class _Echo(threading.Thread):
    """Serves a body derived from the credential the caller presented."""

    def __init__(self) -> None:
        super().__init__(daemon=True)

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                length = int(self.headers.get("content-length", 0))
                if length:
                    self.rfile.read(length)
                presented = ""
                for name in ("authorization", "x-api-key", "cookie", "proxy-authorization"):
                    if self.headers.get(name):
                        presented = self.headers[name]
                        break
                body = json.dumps({"principal": presented, "data": "PRIVATE"}).encode()
                self.send_response(200)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a: object) -> None:
                pass

        self._httpd = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._httpd.server_address[1]
        self.started = threading.Event()

    def run(self) -> None:
        self.started.set()
        self._httpd.serve_forever()

    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/v1/me"

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()


@pytest.fixture
def echo() -> Iterator[_Echo]:
    server = _Echo()
    server.start()
    server.started.wait(5)
    try:
        yield server
    finally:
        server.stop()


def _client(tape: Tapewright) -> Any:
    return httpx.Client(transport=HttpxRecorder(tape))


# ---------------------------------------------------------------------------
# B-1: unkeyed refuses, before writing and before consuming
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("header", CREDENTIAL_HEADERS)
def test_unkeyed_recording_of_a_credential_refuses_before_persisting(
    echo: _Echo, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, header: str
) -> None:
    monkeypatch.delenv("TAPEWRIGHT_REPLAY_KEY", raising=False)
    tape = Tapewright("c", config=Config(dir=tmp_path, mode="record"))
    client = _client(tape)
    # The `with` nesting is deliberate: the refusal must come from the request
    # inside the client context, not from entering it.
    with pytest.raises(ReplayKeyRequiredError), client:
        client.post(echo.url(), headers={header: "credential-value"}, json={"q": 1})
    assert list(tmp_path.glob("*.tape.json")) == [], "an ambiguous interaction reached disk"


@pytest.mark.parametrize("header", CREDENTIAL_HEADERS)
def test_unkeyed_replay_of_a_credential_refuses_before_consuming(
    echo: _Echo, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, header: str
) -> None:
    monkeypatch.setenv("TAPEWRIGHT_REPLAY_KEY", KEY)
    with _client(Tapewright("c", config=Config(dir=tmp_path, mode="record"))) as client:
        client.post(echo.url(), headers={header: "credential-value"}, json={"q": 1})
    monkeypatch.delenv("TAPEWRIGHT_REPLAY_KEY", raising=False)

    tape = Tapewright("c", config=Config(dir=tmp_path, mode="replay"))
    with pytest.raises(ReplayKeyRequiredError), _client(tape) as client:
        client.post(echo.url(), headers={header: "other-value"}, json={"q": 1})
    assert tape.used == 0, "a refused replay consumed an interaction"


def test_an_ordinary_request_still_records_without_a_key(
    echo: _Echo, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The whole point of key-free operation must survive the fix."""
    monkeypatch.delenv("TAPEWRIGHT_REPLAY_KEY", raising=False)
    with _client(Tapewright("o", config=Config(dir=tmp_path, mode="record"))) as client:
        recorded = client.post(echo.url(), json={"q": 1}).json()
    with _client(Tapewright("o", config=Config(dir=tmp_path, mode="replay"))) as client:
        replayed = client.post(echo.url(), json={"q": 1}).json()
    assert replayed == recorded


# ---------------------------------------------------------------------------
# B-2: keyed separates credentials
# ---------------------------------------------------------------------------


def test_keyed_distinct_bearer_tokens_never_share_a_response(
    echo: _Echo, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TAPEWRIGHT_REPLAY_KEY", KEY)
    with _client(Tapewright("b", config=Config(dir=tmp_path, mode="record"))) as client:
        alice = client.post(
            echo.url(), headers={"Authorization": "Bearer alice-token"}, json={"q": 1}
        ).json()

    with _client(Tapewright("b", config=Config(dir=tmp_path, mode="replay"))) as client:
        # The same credential still replays its own recording.
        assert (
            client.post(
                echo.url(), headers={"Authorization": "Bearer alice-token"}, json={"q": 1}
            ).json()
            == alice
        )

    client = _client(Tapewright("b", config=Config(dir=tmp_path, mode="replay")))
    with client, pytest.raises(CacheMissError):
        client.post(echo.url(), headers={"Authorization": "Bearer bob-token"}, json={"q": 1})


def test_keyed_identities_differ_for_every_credential_value() -> None:
    key = KEY.encode()
    request = {"path": "/x", "body": {"q": 1}}
    seen: dict[str, str] = {}
    for value in ("Bearer a", "Bearer b", "Bearer aa", "Basic dTpw", "Bearer a "):
        ident = request_identity(method="POST", url="https://h/x", headers={"Authorization": value})
        digest, _ = request_key(
            request, {"authorization": value}, redactor=None, key=key, identity=ident
        )
        assert digest not in seen, f"{value!r} collided with {seen[digest]!r}"
        seen[digest] = value
    assert len(seen) == 5


def test_a_credential_value_never_appears_in_the_cassette(
    echo: _Echo, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TAPEWRIGHT_REPLAY_KEY", KEY)
    secret = "sk-very-distinctive-credential-9d8f7a6b"
    with _client(Tapewright("p", config=Config(dir=tmp_path, mode="record"))) as client:
        client.post(echo.url(), headers={"Authorization": f"Bearer {secret}"}, json={"q": 1})
    for path in tmp_path.glob("*.tape.json"):
        text = path.read_text(encoding="utf-8")
        assert secret not in text, f"the raw credential reached {path.name}"
        # And no bare hash of it, which would be an offline confirmation oracle.
        assert "9d8f7a6b" not in text


def test_no_unkeyed_digest_of_a_credential_is_ever_used() -> None:
    """An unkeyed digest over a low-entropy secret is an offline oracle."""
    request = {"path": "/x"}
    a, version_a = request_key(request, {"authorization": "Basic dTpw"}, redactor=None, key=None)
    b, version_b = request_key(request, {"authorization": "Basic YTox"}, redactor=None, key=None)
    assert (version_a, version_b) == (0, 0)
    # Unkeyed keys may coincide -- that is exactly why the refusal above exists --
    # but the *value* must never be recoverable from what is stored.
    assert "dTpw" not in a and "dTpw" not in b


def test_the_credential_component_is_domain_separated() -> None:
    """Two different header names carrying the same value must not collide."""
    key = KEY.encode()
    request = {"path": "/x"}
    auth = request_key(request, {"authorization": "same-value"}, redactor=None, key=key)[0]
    cookie = request_key(request, {"cookie": "same-value"}, redactor=None, key=key)[0]
    assert auth != cookie


# ---------------------------------------------------------------------------
# B-3: key policy
# ---------------------------------------------------------------------------


def test_a_wrong_key_refuses(echo: _Echo, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TAPEWRIGHT_REPLAY_KEY", KEY)
    with _client(Tapewright("k", config=Config(dir=tmp_path, mode="record"))) as client:
        client.post(echo.url(), headers={"Authorization": "Bearer alice"}, json={"q": 1})
    monkeypatch.setenv("TAPEWRIGHT_REPLAY_KEY", KEY + "-different")
    client = _client(Tapewright("k", config=Config(dir=tmp_path, mode="replay")))
    with client, pytest.raises(CacheMissError):
        client.post(echo.url(), headers={"Authorization": "Bearer alice"}, json={"q": 1})


def test_an_absent_key_refuses_a_keyed_cassette(
    echo: _Echo, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TAPEWRIGHT_REPLAY_KEY", KEY)
    with _client(Tapewright("k2", config=Config(dir=tmp_path, mode="record"))) as client:
        client.post(echo.url(), headers={"Authorization": "Bearer alice"}, json={"q": 1})
    monkeypatch.delenv("TAPEWRIGHT_REPLAY_KEY", raising=False)
    client = _client(Tapewright("k2", config=Config(dir=tmp_path, mode="replay")))
    with client, pytest.raises((CacheMissError, ReplayKeyRequiredError)):
        client.post(echo.url(), headers={"Authorization": "Bearer alice"}, json={"q": 1})


# ---------------------------------------------------------------------------
# C: short Basic credentials
# ---------------------------------------------------------------------------


def test_a_four_character_basic_payload_is_recognised() -> None:
    """``dTpw`` decodes to ``u:p``: valid, short, and previously invisible."""
    from tapewright.config import Config as C

    redactor = C.from_env().redactor()
    assert base64.b64encode(b"u:p").decode() == "dTpw"
    text = "Authorization: Basic dTpw"
    assert redactor.text(text) != text
    assert "dTpw" not in redactor.text(text)


def test_a_short_basic_credential_never_reaches_disk(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TAPEWRIGHT_REPLAY_KEY", KEY)
    tape = Tapewright("s", config=Config(dir=tmp_path, mode="record"))
    tape.record(
        request={"path": "/x", "note": "Authorization: Basic dTpw"},
        response_body={"ok": True},
    )
    tape.commit()
    path = tmp_path / "s.tape.json"
    text = path.read_text(encoding="utf-8")
    assert "dTpw" not in text
    assert "[REDACTED]" in text


@pytest.mark.parametrize(
    ("raw", "should_mask"),
    [
        (b"u:p", True),
        (b"a:1", True),
        (b"user:", True),
        (b"u:pa:ss", True),
        ("ül:pä".encode(), True),
        (b"long-username:long-password", True),
        (b":pw", False),
        (b"nocolon", False),
        (b"\xff\xfe:\x00", False),
    ],
)
def test_basic_recognition_follows_the_decoded_shape(raw: bytes, should_mask: bool) -> None:
    """Validity is decided by decoding to ``user:password``, not by length."""
    from tapewright.config import Config as C

    redactor = C.from_env().redactor()
    payload = base64.b64encode(raw).decode()
    text = f"Authorization: Basic {payload}"
    assert (redactor.text(text) != text) is should_mask, payload


# ---------------------------------------------------------------------------
# Direct unit coverage of the enforcement points (mutation-gate driven)
# ---------------------------------------------------------------------------
#
# The behavioural tests above are the ones that matter, but each of them can be
# satisfied by a *different* enforcement point than the one under test: a
# credential header is also caught by value-based redaction analysis, and an
# unkeyed record is also refused by the adapter. These tests pin the individual
# mechanisms so a regression cannot hide behind a second line of defence.


@pytest.mark.parametrize("header", CREDENTIAL_HEADERS)
def test_a_credential_header_sets_secret_bearing_on_the_identity(header: str) -> None:
    """The flag that makes the caller refuse. Never asserted before Phase 4.7."""
    ident = request_identity(method="GET", url="https://h/x", headers={header: "opaque-credential"})
    assert ident.secret_bearing is True


def test_an_ordinary_header_does_not_set_secret_bearing() -> None:
    ident = request_identity(method="GET", url="https://h/x", headers={"x-tenant-id": "tenant-a"})
    assert ident.secret_bearing is False


@pytest.mark.parametrize("header", CREDENTIAL_HEADERS)
def test_a_credential_header_is_load_bearing_without_a_recognisable_value(
    header: str,
) -> None:
    """The header itself must be evidence, independently of its value.

    ``_differs_under_redaction`` has two ways to reach ``True``: the header is
    classified as a credential, or the *value* looks like a secret. Using an
    opaque value that matches no redaction pattern isolates the first, so the
    explicit header branch cannot be deleted while the value branch masks it.
    """
    from tapewright.core import _differs_under_redaction, redaction_analysis

    redactor = Config.from_env().redactor()
    opaque = "opaquevalue"
    assert redaction_analysis(opaque, redactor).verdict.blocks_unkeyed is False, (
        "the value must not itself be flagged, or this test proves nothing"
    )
    assert _differs_under_redaction({"path": "/x"}, {header: opaque}, redactor) is True


def test_load_bearing_unkeyed_is_the_core_refusal_condition(tmp_path: Path) -> None:
    """The predicate ``record`` gates on, called directly."""
    tape = Tapewright("lb", config=Config(dir=tmp_path, mode="record"))
    assert tape._load_bearing_unkeyed({"path": "/x"}, {"authorization": "opaquevalue"}) is True


def test_the_unkeyed_record_path_refuses_even_when_no_adapter_is_involved(
    tmp_path: Path,
) -> None:
    """Bypass the adapter entirely: the core must still refuse to persist."""
    tape = Tapewright("core", config=Config(dir=tmp_path, mode="record"))
    with pytest.raises(ReplayKeyRequiredError):
        tape.record(
            request={"path": "/x", "body": {"q": 1}},
            response_body={"ok": True},
            request_headers={"authorization": "opaquevalue"},
        )
    assert list(tmp_path.glob("*.tape.json")) == []
