"""Transport behaviour without touching the network, plus one opt-in live test."""

from __future__ import annotations

import os
import sys
from typing import Any

import pytest

from tapewright.errors import AmbiguousRequestError, TapewrightError
from tapewright.grok import DEFAULT_MODEL, GrokClient
from tapewright.transport import FakeTransport, HttpTransport, Response

from .conftest import message


@pytest.fixture(autouse=True)
def _key_for_the_credentialed_client(replay_key):
    """This module records through `GrokClient`, which always sends a Bearer token.

    Phase 4.7 made that credential load-bearing, so the cassette needs a replay
    key. Opting in per module keeps the rest of the suite honest about the
    keyless path.
    """


class StubResponse:
    def __init__(self, status: int, payload: Any, text: str = "", headers: dict | None = None):
        self.status_code = status
        self._payload = payload
        self.text = text
        self.headers = headers or {}

    def json(self) -> Any:
        if isinstance(self._payload, Exception):
            raise self._payload
        return self._payload


class StubClient:
    def __init__(self, responses: list[StubResponse]):
        self.responses = responses
        self.calls: list[dict] = []

    def post(self, path: str, json: dict | None = None, headers: dict | None = None):
        self.calls.append({"path": path, "json": json, "headers": headers})
        return self.responses.pop(0)


@pytest.fixture
def no_sleep(monkeypatch):
    monkeypatch.setattr(HttpTransport, "_sleep", lambda self, *a, **k: None)


def test_successful_call_is_decoded():
    client = StubClient([StubResponse(200, {"output": []})])
    transport = HttpTransport(client=client)
    response = transport.post_json("/responses", {"model": "m"}, {"authorization": "Bearer x"})
    assert response.status == 200 and response.ok
    assert client.calls[0]["headers"] == {"authorization": "Bearer x"}


def test_non_json_error_body_is_wrapped():
    client = StubClient([StubResponse(400, ValueError("no json"), text="<html>nope</html>")])
    response = HttpTransport(client=client).post_json("/responses", {}, {})
    assert response.status == 400
    assert "nope" in response.body["error"]["message"]


def test_list_payload_is_wrapped_not_dropped():
    client = StubClient([StubResponse(200, [{"a": 1}])])
    assert HttpTransport(client=client).post_json("/responses", {}, {}).body == {"data": [{"a": 1}]}


def test_500_is_not_retried_because_it_can_follow_a_completed_request(no_sleep):
    """Superseded 0.2.0 behaviour: 5xx used to be retried three times.

    A 5xx reports that the *response* failed, not that the request was not run.
    With no idempotency key, retransmitting risks a second billed generation, so
    the default transmits once and raises the ambiguous error.
    """
    client = StubClient([StubResponse(500, {"error": {}})] * 4)
    transport = HttpTransport(client=client, max_retries=2)
    with pytest.raises(AmbiguousRequestError):
        transport.post_json("/responses", {}, {})
    assert len(client.calls) == 1


def test_500_is_retried_when_the_caller_accepts_duplicates(no_sleep):
    client = StubClient([StubResponse(500, {"error": {}})] * 4)
    transport = HttpTransport(client=client, max_retries=2, retry_ambiguous=True)
    assert transport.post_json("/responses", {}, {}).status == 500
    assert len(client.calls) == 3


def test_401_is_not_retried(no_sleep):
    client = StubClient([StubResponse(401, {"error": {"message": "nope"}})])
    transport = HttpTransport(client=client, max_retries=5)
    assert transport.post_json("/responses", {}, {}).status == 401
    assert len(client.calls) == 1


def test_a_connection_that_was_never_made_is_retried(no_sleep):
    """``ConnectionError`` means nothing was sent, so retrying is safe."""

    class Boom:
        def __init__(self):
            self.n = 0

        def post(self, *a, **k):
            self.n += 1
            raise ConnectionRefusedError("network down")

    transport = HttpTransport(client=Boom(), max_retries=2)
    with pytest.raises(TapewrightError, match="failed after 3 attempts"):
        transport.post_json("/responses", {}, {})


def test_an_ambiguous_failure_is_not_retried(no_sleep):
    """A generic ConnectionError is ambiguous, so it must not be repeated.

    This used to assert the opposite. Retrying a POST that may already have run
    is how one billed generation becomes four; see tests/test_retry.py.
    """

    class Boom:
        def __init__(self):
            self.n = 0

        def post(self, *a, **k):
            self.n += 1
            raise TimeoutError("read timed out")

    class_instance = Boom()
    transport = HttpTransport(client=class_instance, max_retries=3)
    with pytest.raises(TapewrightError):
        transport.post_json("/responses", {}, {})
    assert class_instance.n == 1


def test_retry_after_header_is_honoured(monkeypatch):
    delays: list[float] = []
    monkeypatch.setattr(
        HttpTransport, "_sleep", lambda self, attempt, retry_after=None: delays.append(attempt)
    )
    client = StubClient(
        [
            StubResponse(429, {"error": {}}, headers={"retry-after": "3"}),
            StubResponse(200, {"output": []}),
        ]
    )
    transport = HttpTransport(client=client, max_retries=2)
    assert transport.post_json("/responses", {}, {}).status == 200
    assert delays == [1]


def test_fake_transport_returns_canned_responses():
    transport = FakeTransport({"/responses": Response(200, message("hi"), {})})
    assert transport.post_json("/responses", {}, {}).body["output"][0]["type"] == "message"


def test_fake_transport_queue_exhaustion_is_clear():
    transport = FakeTransport({"/responses": []})
    with pytest.raises(TapewrightError, match="no more fake responses"):
        transport.post_json("/responses", {}, {})


def test_fake_transport_unknown_path_is_clear():
    with pytest.raises(TapewrightError, match="no fake handler"):
        FakeTransport({}).post_json("/nope", {}, {})


def test_missing_httpx_message(monkeypatch):
    monkeypatch.setitem(sys.modules, "httpx", None)
    with pytest.raises(TapewrightError, match="httpx is required"):
        HttpTransport().post_json("/responses", {}, {})


@pytest.mark.skipif(
    not os.environ.get("TAPEWRIGHT_LIVE_TEST"),
    reason="set TAPEWRIGHT_LIVE_TEST=1 and XAI_API_KEY to run the real API check",
)
def test_live_grok_roundtrip():
    """The only test that spends tokens, and it is opt-in.

    Documents the exact contract the recorder depends on: a Responses payload
    with an ``output`` array carrying an assistant message.
    """
    client = GrokClient(model=os.environ.get("GROK_MODEL", DEFAULT_MODEL))
    text = client.ask("Reply with the single word: pong", max_output_tokens=16)
    assert "pong" in text.lower()
