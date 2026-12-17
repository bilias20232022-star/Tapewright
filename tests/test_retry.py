"""Retry semantics: never turn one paid call into four.

A POST to an LLM endpoint is not free and not idempotent. The question every
retry decision has to answer is "could the server already have run this?".
These tests pin the answer for each kind of failure.
"""

from __future__ import annotations

import pytest

from tapewright.errors import AmbiguousRequestError, TapewrightError
from tapewright.transport import HttpTransport, classify_failure


@pytest.fixture(autouse=True)
def _key_for_the_credentialed_client(replay_key):
    """This module records through `GrokClient`, which always sends a Bearer token.

    Phase 4.7 made that credential load-bearing, so the cassette needs a replay
    key. Opting in per module keeps the rest of the suite honest about the
    keyless path.
    """


class Recorder:
    """A fake httpx client that fails a scripted number of times."""

    def __init__(self, *failures: BaseException, then=None) -> None:
        self.failures = list(failures)
        self.calls = 0
        self.then = then

    def post(self, path, json=None, headers=None):
        self.calls += 1
        if self.failures:
            raise self.failures.pop(0)
        if self.then is not None:
            return self.then
        raise AssertionError("unexpected extra request")


class FakeResponse:
    def __init__(self, status_code: int, payload: dict, headers: dict | None = None) -> None:
        self.status_code = status_code
        self._payload = payload
        self.headers = headers or {}
        self.text = ""

    def json(self):
        return self._payload


def transport(client, **kwargs) -> HttpTransport:
    kwargs.setdefault("backoff_base", 0.0001)
    kwargs.setdefault("backoff_max", 0.0002)
    return HttpTransport(client=client, **kwargs)


# ---------------------------------------------------------------------------
# Classification
# ---------------------------------------------------------------------------


def test_a_refused_connection_is_certainly_unsent():
    """'Certain' means we know nothing was sent; that is rare and specific."""
    assert classify_failure(ConnectionRefusedError("refused")) == "certain"


def test_a_connect_timeout_is_treated_as_uncertain():
    """Ambiguous on purpose: a bare TimeoutError cannot be distinguished from a
    read timeout by message, and guessing wrong duplicates a paid call."""
    assert classify_failure(TimeoutError("connect timed out")) == "uncertain"


@pytest.mark.parametrize(
    "exc",
    [
        TimeoutError("read timed out after 120s"),
        ConnectionResetError("connection reset by peer"),
        BrokenPipeError("broken pipe"),
        OSError("TLS/SSL connection has been closed (EOF)"),
    ],
)
def test_failures_that_may_have_executed_are_uncertain(exc):
    assert classify_failure(exc) == "uncertain"


def test_unknown_exceptions_are_treated_as_uncertain():
    """Fail closed: an unrecognised transport error may still have been billed."""

    class Weird(Exception):
        pass

    assert classify_failure(Weird("?")) == "uncertain"


def test_httpx_style_names_are_classified_without_importing_httpx():
    connect = type("ConnectError", (Exception,), {})("nope")
    read = type("ReadTimeout", (Exception,), {})("nope")
    assert classify_failure(connect) == "certain"
    assert classify_failure(read) == "uncertain"


# ---------------------------------------------------------------------------
# Behaviour
# ---------------------------------------------------------------------------


def test_ambiguous_timeout_is_not_retried():
    client = Recorder(TimeoutError("read timed out"))
    with pytest.raises(AmbiguousRequestError) as excinfo:
        transport(client, max_retries=3).post_json("/responses", {"model": "m"}, {})
    assert client.calls == 1, "an uncertain POST must be attempted exactly once"
    assert "may already have run" in str(excinfo.value)


def test_ambiguous_error_explains_why_and_offers_a_way_out():
    client = Recorder(ConnectionResetError("reset"))
    with pytest.raises(AmbiguousRequestError) as excinfo:
        transport(client, max_retries=3).post_json("/responses", {}, {})
    message = str(excinfo.value)
    assert "idempotency" in message
    assert "TAPEWRIGHT_RETRY_UNCERTAIN" in message


def test_retry_uncertain_opt_in_restores_retrying():
    """Someone who accepts duplicate generations can ask for the old behaviour."""
    client = Recorder(
        TimeoutError("read timed out"),
        TimeoutError("read timed out"),
        then=FakeResponse(200, {"ok": True}),
    )
    response = transport(client, max_retries=3, retry_uncertain=True).post_json(
        "/responses", {}, {}
    )
    assert response.status == 200
    assert client.calls == 3


def test_connection_refused_is_retried():
    """Nothing was sent, so a retry cannot duplicate work."""
    client = Recorder(
        ConnectionRefusedError("refused"),
        then=FakeResponse(200, {"ok": True}),
    )
    response = transport(client, max_retries=2).post_json("/responses", {}, {})
    assert response.status == 200
    assert client.calls == 2


def test_connection_refused_finally_raises_a_plain_error():
    client = Recorder(*[ConnectionRefusedError("refused")] * 5)
    with pytest.raises(TapewrightError) as excinfo:
        transport(client, max_retries=2).post_json("/responses", {}, {})
    assert not isinstance(excinfo.value, AmbiguousRequestError)
    assert "failed after 3 attempts" in str(excinfo.value)


def test_429_is_retried_because_throttling_happens_before_work_starts():
    """The only status that proves the request never ran.

    A 429 is emitted by the rate limiter, which runs before a generation is
    started, so a retry cannot duplicate a billed call.
    """
    responses = [FakeResponse(429, {"error": {"message": "slow down"}}) for _ in range(2)]

    class Scripted:
        def __init__(self) -> None:
            self.calls = 0

        def post(self, path, json=None, headers=None):
            self.calls += 1
            return responses.pop(0) if responses else FakeResponse(200, {"ok": True})

    scripted = Scripted()
    result = transport(scripted, max_retries=2).post_json("/responses", {}, {})
    assert result.status == 200
    assert scripted.calls == 3


@pytest.mark.parametrize("status", [408, 409, 425, 500, 502, 503, 504])
def test_ambiguous_status_is_not_retried_and_transmits_once(status):
    """A 5xx does not prove the request did not execute.

    A gateway that times out upstream, or a server that fails while serialising a
    completed generation, both return a 5xx for work that already ran and billed.
    With no idempotency key, retrying duplicates it. The client must transmit
    exactly once and report the uncertainty.
    """
    calls = {"n": 0}

    class Scripted:
        def post(self, path, json=None, headers=None):
            calls["n"] += 1
            return FakeResponse(status, {"error": {"message": "upstream"}})

    with pytest.raises(AmbiguousRequestError) as excinfo:
        transport(Scripted(), max_retries=3).post_json("/responses", {}, {})

    assert calls["n"] == 1, "an ambiguous status must not be retransmitted"
    assert excinfo.value.status == status


@pytest.mark.parametrize("status", [408, 409, 425, 500, 502, 503, 504])
def test_ambiguous_status_is_retried_only_when_the_caller_opts_in(status):
    """Advanced users may accept duplicates; the decision must be explicit."""
    responses = [FakeResponse(status, {}) for _ in range(2)]

    class Scripted:
        def __init__(self) -> None:
            self.calls = 0

        def post(self, path, json=None, headers=None):
            self.calls += 1
            return responses.pop(0) if responses else FakeResponse(200, {"ok": True})

    scripted = Scripted()
    result = transport(scripted, max_retries=2, retry_ambiguous=True).post_json(
        "/responses", {}, {}
    )
    assert result.status == 200
    assert scripted.calls == 3


@pytest.mark.parametrize("status", [400, 401, 403, 404, 422])
def test_client_errors_are_not_retried(status):
    class Client:
        def __init__(self) -> None:
            self.calls = 0

        def post(self, path, json=None, headers=None):
            self.calls += 1
            return FakeResponse(status, {"error": {"message": "no"}})

    client = Client()
    result = transport(client, max_retries=3).post_json("/responses", {}, {})
    assert result.status == status
    assert client.calls == 1, "a malformed request will not succeed on retry"


def test_a_successful_response_is_never_retried():
    class Once:
        def __init__(self) -> None:
            self.calls = 0

        def post(self, path, json=None, headers=None):
            self.calls += 1
            return FakeResponse(200, {"ok": True})

    client = Once()
    transport(client, max_retries=5).post_json("/responses", {}, {})
    assert client.calls == 1


def test_retry_after_is_honoured_as_a_lower_bound(monkeypatch):
    slept: list[float] = []

    class Client:
        def __init__(self) -> None:
            self.calls = 0

        def post(self, path, json=None, headers=None):
            self.calls += 1
            if self.calls == 1:
                return FakeResponse(429, {}, {"retry-after": "2"})
            return FakeResponse(200, {"ok": True})

    from tapewright import transport as transport_module

    monkeypatch.setattr(transport_module.time, "sleep", lambda s: slept.append(s))
    transport(Client(), max_retries=2).post_json("/responses", {}, {})
    assert slept and slept[0] >= 2.0


def test_retry_after_is_capped(monkeypatch):
    slept: list[float] = []

    class Client:
        def __init__(self) -> None:
            self.calls = 0

        def post(self, path, json=None, headers=None):
            self.calls += 1
            if self.calls == 1:
                return FakeResponse(429, {}, {"retry-after": "99999"})
            return FakeResponse(200, {"ok": True})

    from tapewright import transport as transport_module

    monkeypatch.setattr(transport_module.time, "sleep", lambda s: slept.append(s))
    transport(Client(), max_retries=2).post_json("/responses", {}, {})
    assert slept[0] <= 30.0 + 1.0


def test_backoff_is_bounded_by_backoff_max(monkeypatch):
    slept: list[float] = []

    class Client:
        def post(self, path, json=None, headers=None):
            return FakeResponse(429, {})

    from tapewright import transport as transport_module

    monkeypatch.setattr(transport_module.time, "sleep", lambda s: slept.append(s))
    transport(Client(), max_retries=4, backoff_base=1.0, backoff_max=0.5).post_json(
        "/responses", {}, {}
    )
    assert all(delay <= 0.5 * 1.5 + 0.001 for delay in slept)


def test_ambiguous_error_is_a_tapewright_error():
    """One except clause in application code must still catch it."""
    assert issubclass(AmbiguousRequestError, TapewrightError)


def test_ambiguous_error_code_is_stable():
    assert AmbiguousRequestError.code == "ambiguous_request"


def test_retry_uncertain_is_configurable_from_the_environment(monkeypatch):
    """The documented env var must actually reach the transport."""
    from tapewright import Config
    from tapewright.grok import GrokClient

    def build() -> object:
        client = GrokClient(api_key="k", config=Config(dir="/tmp/tw", mode="live"))
        return client.transport

    monkeypatch.delenv("TAPEWRIGHT_RETRY_UNCERTAIN", raising=False)
    assert build().retry_uncertain is False
    monkeypatch.setenv("TAPEWRIGHT_RETRY_UNCERTAIN", "1")
    assert build().retry_uncertain is True
    monkeypatch.setenv("TAPEWRIGHT_RETRY_UNCERTAIN", "no")
    assert build().retry_uncertain is False
