"""A POST must not be retransmitted unless we know it did not run.

Regression suite for the 0.2.1 finding: ``_RETRYABLE_STATUS`` included
``{408, 409, 425, 429, 500, 502, 503, 504}``, so a 5xx was retried up to three
times. A 5xx reports that the *response* failed; it does not prove the request was
not executed. A gateway timing out upstream, or a server failing while
serialising a completed generation, both produce a 5xx for work that already ran
and was already billed.

xAI documents no idempotency key for any endpoint, so RFC 9110 §9.2.2 applies:
a client should not automatically retry a non-idempotent request unless it can
detect that the original was never applied. This suite counts POST transmissions
rather than trusting the code under test to report its own retries.
"""

from __future__ import annotations

import pytest

from tapewright.errors import AmbiguousRequestError, TapewrightError
from tapewright.transport import HttpTransport


class Response:
    def __init__(self, status: int, body: dict | None = None, headers: dict | None = None) -> None:
        self.status_code = status
        self._body = body or {}
        self.headers = headers or {}
        self.text = ""

    def json(self) -> dict:
        return self._body


class CountingClient:
    """Records every transmission. The count *is* the assertion."""

    def __init__(self, script) -> None:
        self.script = list(script)
        self.transmissions = 0

    def post(self, path, json=None, headers=None):
        self.transmissions += 1
        item = self.script.pop(0) if len(self.script) > 1 else self.script[0]
        if isinstance(item, BaseException):
            raise item
        return item


@pytest.fixture(autouse=True)
def no_sleep(monkeypatch):
    from tapewright import transport as module

    monkeypatch.setattr(module.time, "sleep", lambda _seconds: None)


def send(script, **kwargs):
    client = CountingClient(script)
    kwargs.setdefault("max_retries", 3)
    kwargs.setdefault("backoff_base", 0.0001)
    kwargs.setdefault("backoff_max", 0.0002)
    return client, HttpTransport(client=client, **kwargs)


# ---------------------------------------------------------------------------
# Certain failures: never sent, so retrying is free
# ---------------------------------------------------------------------------


def test_a_refused_connection_is_retried_because_nothing_was_sent():
    client, transport = send([ConnectionRefusedError("refused") for _ in range(4)])
    with pytest.raises(TapewrightError):
        transport.post_json("/responses", {}, {})
    assert client.transmissions == 4  # 1 + max_retries


def test_a_dns_failure_is_retried_because_nothing_was_sent():
    # classify_failure is duck-typed on the exception class name so it does not
    # have to import httpx; mirror that with a stand-in of the same name.
    GAError = type("gaierror", (OSError,), {})
    client, transport = send([GAError("name resolution failed"), GAError("again"), Response(200)])
    assert transport.post_json("/responses", {}, {}).status == 200
    assert client.transmissions == 3


# ---------------------------------------------------------------------------
# Uncertain failures: may have run, must not be retransmitted by default
# ---------------------------------------------------------------------------


def test_a_read_timeout_is_not_retransmitted():
    class ReadTimeout(Exception):
        pass

    client, transport = send([ReadTimeout("timed out"), Response(200)])
    with pytest.raises(AmbiguousRequestError):
        transport.post_json("/responses", {}, {})
    assert client.transmissions == 1, "an uncertain failure must transmit exactly once"


@pytest.mark.parametrize("status", [408, 409, 425, 500, 502, 503, 504])
def test_an_ambiguous_status_is_not_retransmitted(status):
    """The regression: these were all retried before 0.2.1."""
    client, transport = send([Response(status, {"error": {}}), Response(200)])
    with pytest.raises(AmbiguousRequestError) as excinfo:
        transport.post_json("/responses", {}, {})
    assert client.transmissions == 1
    assert excinfo.value.status == status


@pytest.mark.parametrize("status", [408, 409, 425, 500, 502, 503, 504])
def test_an_ambiguous_status_can_be_retried_when_explicitly_allowed(status):
    """The behaviour is opt-in, not removed: some workloads accept duplicates."""
    client, transport = send(
        [Response(status, {}), Response(status, {}), Response(200)], retry_ambiguous=True
    )
    assert transport.post_json("/responses", {}, {}).status == 200
    assert client.transmissions == 3


# ---------------------------------------------------------------------------
# The one status that proves non-execution
# ---------------------------------------------------------------------------


def test_a_429_is_retried_because_throttling_precedes_the_work():
    client, transport = send([Response(429), Response(429), Response(200)])
    assert transport.post_json("/responses", {}, {}).status == 200
    assert client.transmissions == 3


def test_a_persistent_429_surfaces_after_the_retry_budget():
    client, transport = send([Response(429)])
    assert transport.post_json("/responses", {}, {}).status == 429
    assert client.transmissions == 4


# ---------------------------------------------------------------------------
# Non-retryable client errors
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("status", [400, 401, 403, 404, 422])
def test_a_client_error_is_not_retried(status):
    client, transport = send([Response(status, {"error": {"message": "no"}})])
    assert transport.post_json("/responses", {}, {}).status == status
    assert client.transmissions == 1


# ---------------------------------------------------------------------------
# The error must carry enough context to act on
# ---------------------------------------------------------------------------


def test_the_ambiguous_error_names_the_status_and_the_attempt_count():
    _, transport = send([Response(503, {})])
    with pytest.raises(AmbiguousRequestError) as excinfo:
        transport.post_json("/responses", {}, {})
    message = str(excinfo.value)
    assert "503" in message
    assert "attempt" in message


def test_the_ambiguous_error_explains_why_it_was_not_retried():
    _, transport = send([Response(500, {})])
    with pytest.raises(AmbiguousRequestError) as excinfo:
        transport.post_json("/responses", {}, {})
    hint = getattr(excinfo.value, "hint", "") or str(excinfo.value)
    assert "idempotency" in hint.lower() or "may already have run" in hint.lower()


def test_the_opt_in_is_visible_in_the_error_hint():
    _, transport = send([Response(502, {})])
    with pytest.raises(AmbiguousRequestError) as excinfo:
        transport.post_json("/responses", {}, {})
    assert "TAPEWRIGHT_RETRY_UNCERTAIN" in (getattr(excinfo.value, "hint", "") or "")


# ---------------------------------------------------------------------------
# Transmission counting for the exhaustion path
# ---------------------------------------------------------------------------


def test_exhausted_retries_on_a_certain_failure_raise_a_plain_error():
    client, transport = send([ConnectionRefusedError("no") for _ in range(10)], max_retries=2)
    with pytest.raises(TapewrightError) as excinfo:
        transport.post_json("/responses", {}, {})
    assert not isinstance(excinfo.value, AmbiguousRequestError)
    assert client.transmissions == 3


def test_zero_retries_transmits_once():
    """max_retries=0 must mean one attempt, not a crash or a loop."""
    client, transport = send([Response(429)], max_retries=0)
    assert transport.post_json("/responses", {}, {}).status == 429
    assert client.transmissions == 1


def test_documentation_names_the_switch_that_actually_exists():
    """Guards a docs/code mismatch found while writing the release notes.

    `AmbiguousRequestError`'s docstring pointed at a `retry_uncertain` argument
    that `GrokClient` does not accept; only the environment variable is wired
    there. A reader following the docstring would get a TypeError.
    """
    import inspect

    from tapewright.errors import AmbiguousRequestError
    from tapewright.grok import GrokClient
    from tapewright.transport import HttpTransport

    client_params = inspect.signature(GrokClient.__init__).parameters
    doc = AmbiguousRequestError.__doc__ or ""

    if "retry_uncertain" in doc:
        assert "HttpTransport" in doc, "the docstring must say where that argument lives"
    assert "TAPEWRIGHT_RETRY_UNCERTAIN" in doc
    assert "retry_uncertain" in inspect.signature(HttpTransport.__init__).parameters
    assert "retry_uncertain" not in client_params
