"""Record any ``httpx``-based SDK — including the OpenAI SDK — via its transport.

The problem
-----------
``tapewright`` records at the HTTP boundary, and ``GrokClient`` owns that
boundary. The OpenAI SDK, pointed at ``https://api.x.ai/v1``, owns its *own*
boundary: it builds an ``httpx.Client`` internally. Recording that traffic used
to be impossible without patching the SDK, which is why the previous README said
"works with the official SDK patterns" without proving it.

``httpx`` has a supported extension point for exactly this: a custom
``httpx.BaseTransport``. This module implements one that delegates to a
``Tapewright`` tape, so an SDK call is recorded on first run and replayed from
the cassette afterwards — including the Codex-style streaming and error paths,
because the interception is below the SDK.

Usage
-----
::

    import httpx, openai, tapewright

    sdk = openai.OpenAI(
        api_key="unused-in-replay",
        base_url="https://api.x.ai/v1",
        http_client=httpx.Client(transport=tapewright.HttpxRecorder("my-cassette")),
    )

In ``replay`` mode no socket is opened; a call that was not recorded raises
``CacheMissError``. In ``record`` mode the request goes to the real API, the
response is stored, and the SDK sees an ordinary ``httpx.Response``.

Scope and honest limits
-----------------------
* Request bodies are recorded as parsed JSON. A request with a non-JSON body
  (a file upload) is passed through untouched and **not recorded** — it would
  otherwise be replayed as garbage. That is a deliberate, test-covered line.
* Response bodies are recorded as parsed JSON when they are a JSON object.
  Anything else (plain text, a binary payload, a JSON array) is stored as
  base64 with its media type, so replay returns the original bytes and
  ``content-type`` instead of re-serialising a wrapper object as JSON.
* Matching is positional, like every other tapewright boundary. An SDK call that
  differs from the recording is refused, not silently answered.
* Streaming responses are buffered and recorded whole; a replayed stream is
  delivered as one piece. See ``docs/sdk-integration.md``.
"""

from __future__ import annotations

import base64
import json
from typing import Any

from .core import Tapewright, replay_key_from_env
from .errors import ReplayKeyRequiredError, TapewrightError
from .identity import RequestIdentity, is_credential_header, request_identity

#: Envelope keys for a response body that cannot be represented as JSON. The
#: payload is base64 of the exact bytes read from the wire, so replay does not
#: re-serialise it; ``__content_type__`` carries the media type that used to be
#: lost and replaced with ``application/json``.
_RAW_KEY = "__tapewright_raw__"
_RAW_CONTENT_TYPE = "__content_type__"


class HttpxRecorder:
    """An ``httpx.BaseTransport`` that records and replays through a cassette.

    It satisfies the ``httpx.BaseTransport`` protocol (``handle_request``) using
    only the pieces of an ``httpx.Request``/``Response`` it needs, so the class
    can be constructed and tested without importing ``httpx`` until a request is
    actually handled.
    """

    def __init__(
        self,
        tape: Tapewright | str = "default",
        *,
        inner: Any = None,
        **kwargs: Any,
    ) -> None:
        self.tape = tape if isinstance(tape, Tapewright) else Tapewright(tape, **kwargs)
        # Injectable so tests (and users behind a proxy) can supply their own
        # upstream transport. Defaults to the real network.
        self._inner = inner

    # -- httpx integration ---------------------------------------------------
    def handle_request(self, request: Any) -> Any:
        """Entry point used by ``httpx.Client``."""
        import httpx

        path = request.url.path
        body = _request_json(request)
        if body is None:
            # A non-JSON body cannot be replayed faithfully; do not pretend.
            if self.tape.mode in {"replay", "once"}:
                raise TapewrightError(
                    f"{request.method} {path} has a non-JSON body, which tapewright cannot replay",
                    hint=(
                        "Multipart/file uploads are outside the recorded boundary. Route "
                        "them through a plain httpx client instead."
                    ),
                )
            return self._inner_transport().handle_request(request)

        if request.method.upper() != "POST":
            # Only POSTs are model calls; let the SDK's GETs behave normally.
            return self._inner_transport().handle_request(request)

        # A-4.4-01: identity is the canonical HTTP request, not {method, path,
        # body}. The old tuple let a request to another host, port, scheme,
        # query or tenant header replay this one's response.
        identity = _identity(request, body)
        request_key = _stored_request(request, body, identity)
        # The credential headers, as a mapping, so the key code can HMAC them.
        # They are absent from `identity.to_dict` on purpose; without this the
        # keyed fingerprint cannot distinguish two callers and Phase 4.6's
        # cross-tenant replay survives under a key.
        credential_headers = _credential_header_map(request)
        cache_key = self.tape.key_for(request_key, headers=credential_headers, identity=identity)
        mode = self.tape.mode
        unkeyed = replay_key_from_env() is None

        if mode in {"replay", "once"}:
            # Refuse *before* the cursor (A-4.4-03 ordering: nothing consumed).
            self.tape.assert_replay_safe(
                request_key,
                headers=credential_headers,
                cache_key=cache_key,
                identity=identity,
            )
            recorded = self.tape.replay(cache_key)
            return _build_response(recorded)

        if unkeyed and identity.secret_bearing:
            # A userinfo credential never enters the identity, so an unkeyed key
            # cannot distinguish two of them. Recording it would write a cassette
            # that answers the wrong tenant; refuse instead of doing that.
            raise ReplayKeyRequiredError(cache_key)

        response = self._inner_transport().handle_request(request)
        content = response.read()
        if response.status_code < 400 and content:
            try:
                parsed = json.loads(content)
            except (ValueError, UnicodeDecodeError):
                parsed = None
            if isinstance(parsed, dict):
                # Provenance is redacted at write time: a proxy URL of the form
                # https://user:pw@proxy/v1 would otherwise be written verbatim.
                redacted_provenance = self.tape.redactor.value(
                    {
                        "api": _provenance_url(request),
                        "model": body.get("model"),
                        "style": "httpx-sdk",
                    }
                )
                assert isinstance(redacted_provenance, dict)
                self.tape.provenance = {str(k): str(v) for k, v in redacted_provenance.items()}
                self.tape.record(
                    request=request_key,
                    response_body=parsed,
                    status=response.status_code,
                    headers={
                        k: v for k, v in response.headers.items() if k.lower() == "content-type"
                    },
                    identity=identity,
                    request_headers=credential_headers,
                )
            else:
                # A non-JSON response (a PDF, a plain-text error, a binary
                # attachment) cannot be stored as a JSON value and replayed as
                # one: the old ``{"raw_text": ...}`` payload came back with
                # ``content-type: application/json`` and the original bytes were
                # gone. Base64 keeps the exact bytes and records the media type
                # so replay hands the SDK the same response shape.
                self.tape.record(
                    request=request_key,
                    response_body={
                        _RAW_KEY: base64.b64encode(content).decode("ascii"),
                        _RAW_CONTENT_TYPE: response.headers.get("content-type", ""),
                    },
                    status=response.status_code,
                    headers={
                        k: v for k, v in response.headers.items() if k.lower() == "content-type"
                    },
                    identity=identity,
                    request_headers=credential_headers,
                )
        return httpx.Response(
            status_code=response.status_code,
            headers=dict(response.headers),
            content=content,
            request=request,
        )

    def _inner_transport(self) -> Any:
        if self._inner is None:
            import httpx

            self._inner = httpx.HTTPTransport()
        return self._inner

    # -- lifecycle -----------------------------------------------------------
    def close(self) -> None:  # pragma: no cover - httpx calls this
        if self._inner is not None and hasattr(self._inner, "close"):
            self._inner.close()

    def __enter__(self) -> HttpxRecorder:
        return self

    def __exit__(self, *exc: object) -> None:  # pragma: no cover - httpx calls this
        self.close()


def _identity(request: Any, body: dict[str, Any] | None) -> RequestIdentity:
    """The canonical identity of an ``httpx.Request`` (A-4.4-01).

    ``request.headers.multi_items()`` is used when available so duplicated
    headers are preserved in order; ``dict(request.headers)`` collapses them and
    would silently drop a second ``Accept`` or ``X-Tenant-Id``.
    """
    headers: Any = getattr(request.headers, "multi_items", None)
    pairs = headers() if callable(headers) else dict(request.headers).items()
    return request_identity(
        method=str(request.method),
        url=str(request.url),
        headers=list(pairs),
        body=body if body is not None else request.content,
    )


def _credential_header_map(request: Any) -> dict[str, str] | None:
    """Credential request headers, for keyed fingerprinting only.

    ``None`` when the request carries none, so an ordinary request's key is
    unchanged. Never stored: this mapping exists only to be HMAC'd.
    """
    pairs: Any = getattr(request.headers, "multi_items", None)
    items = pairs() if callable(pairs) else dict(request.headers).items()
    found: dict[str, str] = {}
    for name, value in items:
        if is_credential_header(str(name)):
            # A repeated credential header is joined in order: two cookies are
            # not the same request as one, and collapsing them would be an
            # equivalence claim the server need not make.
            key = str(name).strip().lower()
            found[key] = f"{found[key]}\n{value}" if key in found else str(value)
    return found or None


def _stored_request(
    request: Any, body: dict[str, Any] | None, identity: RequestIdentity
) -> dict[str, Any]:
    """The envelope written to the cassette.

    Superset of the historic ``{method, path, body}`` so a cassette stays
    readable, plus the components the old build discarded. Credentials are not
    among them: userinfo is dropped and flagged by the redactor at write time.
    """
    stored: dict[str, Any] = {
        "method": identity.method,
        "scheme": identity.scheme,
        "host": identity.host,
        "port": identity.port,
        "path": identity.path,
        "query": identity.query,
        "headers": [list(pair) for pair in identity.headers],
        "body": identity.body,
    }
    return stored


def _provenance_url(request: Any) -> str:
    """The request URL without path/query, with userinfo removed."""
    try:
        return str(request.url.copy_with(path="", query=None, fragment=None))
    except TypeError:  # pragma: no cover - older httpx signatures
        return str(request.url.copy_with(path=""))


def _request_json(request: Any) -> dict[str, Any] | None:
    try:
        raw = request.content
    except Exception:  # pragma: no cover - defensive
        return None
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        return None
    return parsed if isinstance(parsed, dict) else None


def _build_response(recorded: Any) -> Any:
    import httpx

    body = recorded.response_body
    if recorded.status >= 400:
        raise _api_error(recorded.status, body)
    headers = dict(recorded.headers or {})
    raw = body.get(_RAW_KEY) if isinstance(body, dict) else None
    if isinstance(raw, str):
        content = base64.b64decode(raw)
        media_type = body.get(_RAW_CONTENT_TYPE) if isinstance(body, dict) else None
        if media_type and not headers.get("content-type"):
            headers["content-type"] = media_type
        return httpx.Response(status_code=recorded.status, headers=headers, content=content)
    return httpx.Response(
        status_code=recorded.status,
        headers=headers or {"content-type": "application/json"},
        content=json.dumps(body).encode("utf-8"),
    )


def _api_error(status: int, body: dict[str, Any]) -> TapewrightError:
    from .grok import _api_error as build

    return build(status, body)


__all__ = ["HttpxRecorder"]
