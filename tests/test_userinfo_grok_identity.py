"""F-48-01 end-to-end: URL userinfo must identify the credential it authenticates.

The independent Phase 4.8 audit proved cross-tenant response substitution through
the public Grok adapter:

1. record with ``base_url="http://alice:alicepw@host/v1"`` and a shared API key;
2. stop the server;
3. replay with ``base_url="http://bob:bobpw@host/v1"`` and the *same* API key;
4. bob was served alice's recorded response, offline, with no error.

The stored identity was ``{"headers": {}}``: ``_canonical_authority`` parsed the
userinfo to set ``secret_bearing`` and then dropped it, so it never reached the
keyed credential HMAC in ``core.request_key``.

These tests exercise the public ``GrokClient`` API against a real local server and
assert on *behaviour* -- what a caller receives -- never on source text. The
"safe" assertions are paired with a same-credential baseline so that a fixture
that simply cannot replay would not pass vacuously.
"""

from __future__ import annotations

import base64
import json
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from tapewright.config import Config
from tapewright.core import Tapewright
from tapewright.errors import CacheMissError, ReplayKeyRequiredError
from tapewright.grok import GrokClient

ALICE_PAYLOAD = "ALICE-PRIVATE-PAYLOAD-4c1f"
BOB_PAYLOAD = "BOB-PRIVATE-PAYLOAD-9a2e"

REPLAY_KEY = "phase-4.9-userinfo-test-key-0123456789"


class _Server:
    """A deterministic local server that answers by *effective* Basic credential.

    The whole point of the audit's reproduction is that the server branches on
    the credential. If it returned one payload for everybody, a cross-tenant
    substitution would be invisible even when it happened.
    """

    def __init__(self) -> None:
        self.requests: list[dict[str, str]] = []
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> str:
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args: Any) -> None:
                pass

            def do_POST(self) -> None:
                length = int(self.headers.get("content-length", 0))
                self.rfile.read(length)
                headers = {k.lower(): v for k, v in self.headers.items()}
                outer.requests.append(headers)
                payload = outer.payload_for(headers.get("authorization"))
                body = json.dumps(
                    {
                        "output": [
                            {
                                "type": "message",
                                "role": "assistant",
                                "content": [{"type": "output_text", "text": payload}],
                            }
                        ]
                    }
                ).encode()
                self.send_response(200)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(body)))
                # No keep-alive: the fixture must not leak sockets into the next
                # test, which pytest turns into an unraisable-exception warning.
                self.send_header("connection", "close")
                self.end_headers()
                self.wfile.write(body)

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return f"127.0.0.1:{self._server.server_port}"

    @staticmethod
    def payload_for(authorization: str | None) -> str:
        """Branch on the *decoded* Basic credential, as a real Basic server does."""
        if not authorization or not authorization.startswith("Basic "):
            return "NO-CREDENTIAL-PAYLOAD"
        try:
            decoded = base64.b64decode(authorization[6:]).decode("utf-8")
        except Exception:  # pragma: no cover - malformed header
            return "UNDECODABLE-PAYLOAD"
        user = decoded.split(":", 1)[0]
        return {"alice": ALICE_PAYLOAD, "bob": BOB_PAYLOAD}.get(user, "UNKNOWN-PAYLOAD")

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            # Keep-alive sockets outlive the handler; close them explicitly or
            # pytest reports an unraisable exception from the socket destructor.
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None


class _NetworkForbidden:
    """A transport that fails the test if replay touches the network at all."""

    def __init__(self) -> None:
        self.calls = 0

    def post_json(self, path: str, body: dict[str, Any], headers: Any) -> Any:
        self.calls += 1
        raise AssertionError(
            f"replay performed network I/O (POST {path}); the cassette should have answered offline"
        )


@contextmanager
def _server() -> Iterator[tuple[_Server, str]]:
    srv = _Server()
    try:
        authority = srv.start()
        yield srv, authority
    finally:
        srv.stop()


@pytest.fixture(autouse=True)
def _key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TAPEWRIGHT_REPLAY_KEY", REPLAY_KEY)
    monkeypatch.delenv("XAI_API_KEY", raising=False)


def _cassette_bytes(directory: Path) -> str:
    files = list(directory.glob("*.json"))
    assert files, f"no cassette written under {directory}"
    return "\n".join(path.read_text(encoding="utf-8") for path in files)


def _record(directory: Path, authority: str, userinfo: str) -> str:
    tape = Tapewright("grok", config=Config(dir=directory, mode="record"))
    client = GrokClient(
        tape=tape,
        api_key="shared-team-key",
        base_url=f"http://{userinfo}@{authority}/v1",
    )
    return client.ask("hi")


# ---------------------------------------------------------------------------
# The audit's exact architecture
# ---------------------------------------------------------------------------


def test_different_userinfo_cannot_replay_another_callers_response(
    tmp_path: Path,
) -> None:
    """F-48-01. Record as alice over a real server; replay as bob with no network.

    This is the headline reproduction. Alice's recording must not be reachable
    with a different proxy credential, and the miss must leave the cursor alone.
    """
    with _server() as (srv, authority):
        recorded = _record(tmp_path, authority, "alice:alicepw")
        assert recorded == ALICE_PAYLOAD, "fixture: the server must branch on the credential"
        # The server really did receive Basic, not the shared Bearer API key.
        assert srv.requests[-1]["authorization"].startswith("Basic ")

    # Server is gone. Any network access now is a test failure.
    offline = _NetworkForbidden()
    tape = Tapewright("grok", config=Config(dir=tmp_path, mode="replay"))
    bob = GrokClient(
        tape=tape,
        api_key="shared-team-key",
        transport=offline,
        base_url=f"http://bob:bobpw@{authority}/v1",
    )
    with pytest.raises(CacheMissError):
        bob.ask("hi")
    assert offline.calls == 0, "the miss must be decided offline"
    assert tape.used == 0, "a refused replay must not consume the interaction"


def test_the_same_userinfo_still_replays_the_recording(tmp_path: Path) -> None:
    """The baseline that makes the miss above meaningful.

    Without this, ``test_different_userinfo_cannot_replay_another_callers_response``
    would pass even if the cassette were unreadable for every caller.
    """
    with _server() as (_srv, authority):
        assert _record(tmp_path, authority, "alice:alicepw") == ALICE_PAYLOAD

    offline = _NetworkForbidden()
    tape = Tapewright("grok", config=Config(dir=tmp_path, mode="replay"))
    alice = GrokClient(
        tape=tape,
        api_key="shared-team-key",
        transport=offline,
        base_url=f"http://alice:alicepw@{authority}/v1",
    )
    assert alice.ask("hi") == ALICE_PAYLOAD
    assert offline.calls == 0
    assert tape.used == 1


def test_the_raw_password_never_reaches_the_cassette(tmp_path: Path) -> None:
    """Userinfo is redacted from disk while still identifying the credential."""
    with _server() as (_srv, authority):
        _record(tmp_path, authority, "alice:alicepw")
    raw = _cassette_bytes(tmp_path)
    assert "alicepw" not in raw
    assert "alice:alicepw" not in raw
    assert ALICE_PAYLOAD in raw, "the response itself is the recording"


def test_userinfo_is_absent_from_the_stored_request_identity(tmp_path: Path) -> None:
    """The identity stays credential-free; only the HMAC covers the credential.

    Phase 4.9 must not fix a keying bug by writing a credential to disk. The
    stored ``request`` envelope is what ``lint`` and ``scrub`` read, so it must not
    gain a userinfo field.
    """
    with _server() as (_srv, authority):
        _record(tmp_path, authority, "alice:alicepw")
    document = json.loads(next(tmp_path.glob("*.json")).read_text(encoding="utf-8"))
    interactions = document["body"]["interactions"]
    assert interactions, "fixture: expected at least one interaction"
    for interaction in interactions:
        serialised = json.dumps(interaction["request"])
        assert "alicepw" not in serialised
        assert "alice" not in serialised, "userinfo must not be in the identity at all"


# ---------------------------------------------------------------------------
# Keyed / unkeyed contract
# ---------------------------------------------------------------------------


def test_keyless_recording_of_userinfo_is_refused_before_persistence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Without a replay key a userinfo request must not be written at all."""
    monkeypatch.delenv("TAPEWRIGHT_REPLAY_KEY", raising=False)
    monkeypatch.delenv("TAPEWRIGHT_MAC_KEY", raising=False)
    with _server() as (_srv, authority):
        tape = Tapewright("grok", config=Config(dir=tmp_path, mode="record"))
        client = GrokClient(
            tape=tape,
            api_key="should-not-be-used",
            base_url=f"http://alice:alicepw@{authority}/v1",
        )
        with pytest.raises(ReplayKeyRequiredError):
            client.ask("hi")

    # Refused before anything was written.
    assert list(tmp_path.glob("*.json")) == [], "a refused record must persist nothing"
    raw = "".join(p.read_text(encoding="utf-8") for p in tmp_path.rglob("*") if p.is_file())
    assert "alicepw" not in raw


def test_a_wrong_replay_key_does_not_serve_the_recording(tmp_path: Path) -> None:
    """A key is a secret, not a marker: the wrong one must miss, not match."""
    with _server() as (_srv, authority):
        _record(tmp_path, authority, "alice:alicepw")

    tape = Tapewright("grok", config=Config(dir=tmp_path, mode="replay"))
    bob = GrokClient(
        tape=tape,
        api_key="shared-team-key",
        transport=_NetworkForbidden(),
        base_url=f"http://bob:bobpw@{authority}/v1",
    )
    with pytest.raises(CacheMissError):
        bob.ask("hi")


def test_the_shared_api_key_cannot_make_two_proxy_credentials_equal(
    tmp_path: Path,
) -> None:
    """The exact equivalence the audit broke: same ``api_key``, different userinfo.

    Both clients present the same Bearer ``api_key``; only the URL userinfo
    differs. They must not share a cache key.
    """
    with _server() as (_srv, authority):
        _record(tmp_path, authority, "alice:alicepw")
    document = json.loads(next(tmp_path.glob("*.json")).read_text(encoding="utf-8"))
    recorded_key = document["body"]["interactions"][0]["cache_key"]

    tape = Tapewright("grok", config=Config(dir=tmp_path, mode="replay"))
    bob = GrokClient(
        tape=tape,
        api_key="shared-team-key",
        transport=_NetworkForbidden(),
        base_url=f"http://bob:bobpw@{authority}/v1",
    )
    with pytest.raises(CacheMissError) as caught:
        bob.ask("hi")
    # Not merely "some error": the key bob computed differs from the recorded one.
    assert caught.value.cache_key != recorded_key
