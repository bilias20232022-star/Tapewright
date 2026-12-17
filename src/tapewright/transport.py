"""HTTP transport: the only place that talks to the network.

Any object exposing ``post_json(path, body, headers) -> Response`` works as a
transport, which keeps the engine testable and lets enterprise users plug in
their own egress proxy.
"""

from __future__ import annotations

import contextlib
import json
import random
import time
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Protocol, cast

from .errors import AmbiguousRequestError, TapewrightError


@dataclass(slots=True)
class Response:
    status: int
    body: dict[str, Any]
    headers: dict[str, str]

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300


class Transport(Protocol):
    def post_json(
        self, path: str, body: dict[str, Any], headers: Mapping[str, str]
    ) -> Response:  # pragma: no cover - protocol
        ...


#: Statuses that prove the request was *not* executed, so retrying a POST is
#: safe. Only 429 belongs here, and only because throttling happens before the
#: work starts.
#:
#: 408, 409, 425 and 5xx were previously in this set. They are not proof:
#:
#: * ``408 Request Timeout`` is emitted by a proxy that gave up waiting, not
#:   necessarily by a server that never ran the handler.
#: * ``409``/``425`` are application-specific; neither guarantees non-execution.
#: * ``500``/``502``/``503``/``504`` mean a response failed, which can happen
#:   *after* a paid generation completed — a gateway that times out upstream is
#:   the ordinary case. xAI documents no idempotency key, so a retry there starts
#:   a second billed request.
#:
#: See ``_CERTAIN_RETRY`` for the exceptions where a retry is still defensible.
_CERTAIN_RETRY_STATUS = {429}

#: Statuses that are ambiguous: the server responded, but we cannot prove the
#: request did not run. Retried only when the caller explicitly opts in.
_AMBIGUOUS_STATUS = {408, 409, 425, 500, 502, 503, 504}

#: Retained for callers that imported it; it is no longer the retry decision.
_RETRYABLE_STATUS = _CERTAIN_RETRY_STATUS | _AMBIGUOUS_STATUS


class HttpTransport:
    """``httpx``-backed transport that retries only *certain* failures.

    The distinction this class is built around is whether a POST might already
    have been processed when it failed. Retrying a request that the server never
    saw is free; retrying one that it may have executed duplicates the work and,
    with a paid API, duplicates the bill.

    - **Certain, retryable.** A ``429`` response: throttling is decided before
      the request runs, so retrying is a new attempt rather than a duplicate.
    - **Certain, not retryable.** Other 4xx client errors, or a connection that
      was never established (DNS failure, connection refused, connect timeout).
    - **Ambiguous.** ``408``, ``409``, ``425`` and ``5xx`` prove the server
      responded but not that the request did not run, so they raise
      :class:`AmbiguousRequestError` unless ``retry_ambiguous=True``. A read
      timeout, or a connection lost mid-response, is uncertain for the same
      reason: the request may have run. xAI documents no idempotency-key
      mechanism that would make the retry safe. Opt in with
      ``retry_uncertain=True`` if duplicate generations are acceptable for your
      workload.
    """

    def __init__(
        self,
        base_url: str = "https://api.x.ai/v1",
        *,
        timeout: float = 120.0,
        max_retries: int = 3,
        backoff_base: float = 0.5,
        backoff_max: float = 8.0,
        client: Any | None = None,
        retry_uncertain: bool = False,
        retry_ambiguous: bool = False,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.max_retries = max_retries
        self.backoff_base = backoff_base
        self.backoff_max = backoff_max
        self.retry_uncertain = retry_uncertain
        self.retry_ambiguous = retry_ambiguous
        self._client = client

    def _get_client(self) -> Any:
        if self._client is None:
            try:
                import httpx
            except ImportError as exc:  # pragma: no cover - documented dependency
                raise TapewrightError(
                    "httpx is required for live API calls: pip install 'tapewright[live]'"
                ) from exc
            self._client = httpx.Client(timeout=self.timeout, base_url=self.base_url)
        return self._client

    def post_json(self, path: str, body: dict[str, Any], headers: Mapping[str, str]) -> Response:
        client = self._get_client()
        attempt = 0
        last_error: Exception | None = None
        while attempt <= self.max_retries:
            attempt += 1
            try:
                raw = client.post(path, json=body, headers=dict(headers))
            except Exception as exc:
                last_error = exc
                if classify_failure(exc) == "uncertain" and not self.retry_uncertain:
                    # Do not retry: the request may already have been executed.
                    raise AmbiguousRequestError(path, attempt, exc) from exc
                if attempt > self.max_retries:
                    break
                self._sleep(attempt)
                continue
            payload = _decode(raw)
            if raw.status_code in _CERTAIN_RETRY_STATUS and attempt <= self.max_retries:
                self._sleep(attempt, retry_after=raw.headers.get("retry-after"))
                continue
            if raw.status_code in _AMBIGUOUS_STATUS:
                # The status alone does not prove the request was not executed.
                # Fail closed and let the caller decide, rather than doubling the
                # bill on the caller's behalf.
                if not self.retry_ambiguous and attempt <= self.max_retries:
                    raise AmbiguousRequestError(
                        path,
                        attempt,
                        TapewrightError(
                            f"server returned {raw.status_code}, which may mean the "
                            "request ran before the response failed"
                        ),
                        status=raw.status_code,
                    )
                if attempt <= self.max_retries:
                    self._sleep(attempt, retry_after=raw.headers.get("retry-after"))
                    continue
            return Response(
                status=raw.status_code,
                body=payload,
                headers={k.lower(): v for k, v in raw.headers.items()},
            )
        raise TapewrightError(
            f"request to {path} failed after {attempt} attempts: {last_error}",
            hint="Check network egress, then retry or record with TAPEWRIGHT_MODE=record.",
        )

    def _sleep(self, attempt: int, retry_after: str | None = None) -> None:
        delay = min(self.backoff_max, self.backoff_base * (2 ** (attempt - 1)))
        delay += random.uniform(0, delay / 2)
        if retry_after:
            with contextlib.suppress(ValueError):
                delay = max(delay, min(float(retry_after), 30.0))
        time.sleep(delay)


def classify_failure(exc: BaseException) -> str:
    """Classify a transport exception as ``"certain"`` or ``"uncertain"``.

    Duck-typed on purpose: ``httpx`` is an optional dependency, so the module
    must not import it. A failure is *uncertain* only when the request had a
    chance to reach the server and we never learned the outcome.
    """
    name = type(exc).__name__
    # Never sent, or provably not processed: safe to retry.
    if name in {"ConnectError", "ConnectTimeout", "ConnectionRefusedError", "gaierror"}:
        return "certain"
    if isinstance(exc, (ConnectionRefusedError,)):
        return "certain"
    # Possibly sent and possibly executed.
    if name in {"ReadTimeout", "ReadError", "NetworkError", "ProtocolError", "RemoteProtocolError"}:
        return "uncertain"
    if isinstance(
        exc, (TimeoutError, ConnectionResetError, ConnectionAbortedError, BrokenPipeError)
    ):
        return "uncertain"
    message = str(exc).lower()
    if any(token in message for token in ("timed out", "timeout", "closed", "reset", "eof")):
        return "uncertain"
    # Unknown exceptions: assume the worst rather than risk a duplicate charge.
    return "uncertain"


def _decode(raw: Any) -> dict[str, Any]:
    try:
        payload = raw.json()
    except (ValueError, json.JSONDecodeError):
        return {"error": {"message": raw.text[:500] or "empty response"}}
    if isinstance(payload, dict):
        return payload
    return {"data": payload}


class FakeTransport:
    """In-memory transport for tests and offline demos.

    ``handlers`` maps a path prefix to a callable receiving the request body and
    returning a :class:`Response`, or a list of pre-baked responses served in
    order. This is how the project's own test suite exercises the full agent
    without a network or an API key.
    """

    def __init__(self, handlers: Mapping[str, Any], *, record: bool = False) -> None:
        self.handlers = dict(handlers)
        self.record = record
        self.requests: list[tuple[str, dict[str, Any]]] = []

    def post_json(self, path: str, body: dict[str, Any], headers: Mapping[str, str]) -> Response:
        self.requests.append((path, body))
        for prefix, handler in self.handlers.items():
            if not path.startswith(prefix):
                continue
            if callable(handler):
                return cast(Response, handler(body))
            if isinstance(handler, list):
                if not handler:
                    raise TapewrightError(f"no more fake responses for {path}")
                item = handler.pop(0)
                return cast(Response, item(body) if callable(item) else item)
            return cast(Response, handler)
        raise TapewrightError(f"no fake handler for {path}")
