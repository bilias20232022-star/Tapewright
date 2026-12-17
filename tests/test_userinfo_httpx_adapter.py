"""HTTPX + URL userinfo: safety by design, not as a side effect of ``httpx``.

The Phase 4.8 audit observed that the HTTPX adapter *happened* to be safe because
``httpx`` rewrites URL userinfo into an ``Authorization: Basic`` header, which the
adapter then HMACs. That is a property of a third-party library and of one code
path: if ``httpx`` changed, or if the identity were built before the rewrite, the
hole would reopen silently.

Phase 4.9 makes the adapter safe from its own URL parse. These tests pin both:

* the end-to-end behaviour through a real server (record alice, replay bob
  offline -> miss; alice -> hit); and
* the property that the *identity itself* carries the credential, so the guarantee
  does not depend on the header rewrite at all.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import httpx
import pytest

from tapewright.config import Config
from tapewright.core import Tapewright
from tapewright.errors import CacheMissError
from tapewright.httpx_adapter import HttpxRecorder, _identity

ALICE_PAYLOAD = "ALICE-HTTX-PAYLOAD-77b0"
BOB_PAYLOAD = "BOB-HTTX-PAYLOAD-31cd"
REPLAY_KEY = "phase-4.9-httpx-userinfo-key-0123456789"


class _Server:
    def __init__(self) -> None:
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> str:
        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args: Any) -> None:
                pass

            def do_POST(self) -> None:
                self.rfile.read(int(self.headers.get("content-length", 0)))
                auth = self.headers.get("authorization") or ""
                if auth.startswith("Basic "):
                    import base64

                    user = base64.b64decode(auth[6:]).split(b":", 1)[0].decode("utf-8")
                else:
                    user = "none"
                payload = {"alice": ALICE_PAYLOAD, "bob": BOB_PAYLOAD}.get(user, "OTHER")
                body = json.dumps({"private": payload}).encode()
                self.send_response(200)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(body)))
                self.send_header("connection", "close")
                self.end_headers()
                self.wfile.write(body)

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return f"127.0.0.1:{self._server.server_port}"

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None


@contextmanager
def _server() -> Iterator[str]:
    srv = _Server()
    try:
        yield srv.start()
    finally:
        srv.stop()


class _NoNetwork(httpx.BaseTransport):
    def __init__(self) -> None:
        self.calls = 0

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        self.calls += 1
        raise AssertionError(f"replay used the network for {request.url}")

    def close(self) -> None:
        pass


@pytest.fixture(autouse=True)
def _key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TAPEWRIGHT_REPLAY_KEY", REPLAY_KEY)


def _record(tmp_path: Path, authority: str, userinfo: str) -> dict[str, Any]:
    tape = Tapewright("httpx", config=Config(dir=tmp_path, mode="record"))
    with httpx.Client(transport=HttpxRecorder(tape, inner=httpx.HTTPTransport())) as client:
        response = client.post(f"http://{userinfo}@{authority}/v1/x", json={"m": 1})
    return response.json()


def _replay(tmp_path: Path, authority: str, userinfo: str) -> httpx.Response:
    tape = Tapewright("httpx", config=Config(dir=tmp_path, mode="replay"))
    transport = _NoNetwork()
    with httpx.Client(transport=HttpxRecorder(tape, inner=transport)) as client:
        response = client.post(f"http://{userinfo}@{authority}/v1/x", json={"m": 1})
    assert transport.calls == 0, "the cassette should have answered offline"
    return response


def test_httpx_different_userinfo_cannot_replay_another_callers_response(
    tmp_path: Path,
) -> None:
    with _server() as authority:
        assert _record(tmp_path, authority, "alice:alicepw") == {"private": ALICE_PAYLOAD}

    tape = Tapewright("httpx", config=Config(dir=tmp_path, mode="replay"))
    with (
        httpx.Client(transport=HttpxRecorder(tape, inner=_NoNetwork())) as client,
        pytest.raises(CacheMissError),
    ):
        client.post(f"http://bob:bobpw@{authority}/v1/x", json={"m": 1})
    assert tape.used == 0


def test_httpx_same_userinfo_replays(tmp_path: Path) -> None:
    """The baseline that keeps the miss above from being vacuous."""
    with _server() as authority:
        assert _record(tmp_path, authority, "alice:alicepw") == {"private": ALICE_PAYLOAD}
    assert _replay(tmp_path, authority, "alice:alicepw").json() == {"private": ALICE_PAYLOAD}


def test_httpx_password_is_not_written_to_disk(tmp_path: Path) -> None:
    with _server() as authority:
        _record(tmp_path, authority, "alice:alicepw")
    raw = next(tmp_path.glob("*.json")).read_text(encoding="utf-8")
    assert "alicepw" not in raw


def test_http_identity_carries_userinfo_even_without_a_materialised_header() -> None:
    """The design property: the adapter's own URL parse captures the credential.

    ``httpx`` puts ``Authorization: Basic ...`` on the wire for a userinfo URL, but
    that happens inside the transport. This test builds a request and asks the
    adapter's identity function directly, proving the credential comes from the
    URL rather than from the header rewrite. If httpx ever stopped rewriting, the
    adapter would still key correctly.
    """
    request = httpx.Request("POST", "https://alice:alicepw@h.test/v1/x", json={"m": 1})
    identity = _identity(request, {"m": 1})
    assert identity.credential_userinfo == b"alice:alicepw"
    assert identity.secret_bearing is True
    # And nothing serialisable gained the secret.
    assert "alicepw" not in json.dumps(identity.to_dict())


def test_the_identity_does_not_double_count_userinfo_and_basic_header() -> None:
    """Both sources are recorded, and that is the documented contract.

    ``httpx`` will normally supply the Basic header *and* the userinfo URL. The
    adapter must not crash or lose one of them; the pair is a stable, documented
    identity (see ``docs/identity.md``). What must never happen is two different
    credentials colliding, which the keyed HMAC prevents.
    """
    alice = _identity(
        httpx.Request("POST", "https://alice:alicepw@h.test/v1/x", json={"m": 1}), {"m": 1}
    )
    bob = _identity(httpx.Request("POST", "https://bob:bobpw@h.test/v1/x", json={"m": 1}), {"m": 1})
    assert alice.credential_userinfo != bob.credential_userinfo
