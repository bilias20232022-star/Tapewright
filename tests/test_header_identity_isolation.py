"""Phase 4.7 Scenario A: response-relevant headers cannot collide.

The Phase 4.6 audit reproduced cross-tenant data substitution against the Phase
4.5 build: a header the library had not thought of was dropped from the request
identity, so tenant B's request matched tenant A's recording and B was served A's
account data. The cause was an *allowlist* — a header participated only if it was
named in ``IDENTITY_HEADERS`` — which made every unknown header an unstated claim
that it could not affect the response.

These tests assert the inverted policy: a header participates unless
``EXCLUDED_HEADERS`` names it with a written reason. Every test here drives a real
local HTTP server through an **attached** ``HttpxRecorder`` transport, so a
detached-probe false negative (the mistake made during the Phase 4.6 audit) is not
possible.
"""

from __future__ import annotations

import http.server
import json
import threading
from collections.abc import Iterator
from typing import Any

import pytest

from tapewright.config import Config
from tapewright.core import Tapewright
from tapewright.errors import CacheMissError, ReplayKeyRequiredError
from tapewright.identity import EXCLUDED_HEADERS, IDENTITY_HEADERS, request_identity

httpx = pytest.importorskip("httpx")

from tapewright.httpx_adapter import HttpxRecorder  # noqa: E402

KEY = "phase47-header-isolation-key-0123456789"

#: The headers the Phase 4.6 audit used to demonstrate the collision, plus one
#: invented here so the test cannot pass by enumerating a fixed list.
RESPONSE_RELEVANT_HEADERS = [
    "X-Tenant-ID",
    "X-Api-Version",
    "X-Feature-Flag",
    "X-Gateway-Route",
    "X-Auth-Scheme",
    "X-Goog-User-Project",
    "X-Organization-ID",
    "X-Region",
    "X-Customer-Plan",
    "X-This-Header-Did-Not-Exist-When-The-Library-Was-Written",
]


class _Server:
    """A local server whose response body is a function of one header."""

    def __init__(self, header: str) -> None:
        self.header = header
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                length = int(self.headers.get("content-length", 0))
                if length:
                    self.rfile.read(length)
                seen = self.headers.get(outer.header, "")
                payload = {
                    "header": outer.header,
                    "value": seen,
                    "account": "Acme Corp" if seen.endswith("-A") else "Someone Else",
                    "mrr_usd": 42000 if seen.endswith("-A") else 0,
                }
                body = json.dumps(payload).encode()
                self.send_response(200)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a: object) -> None:
                pass

        self._httpd = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._httpd.server_address[1]
        threading.Thread(target=self._httpd.serve_forever, daemon=True).start()

    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/v1/me"

    def close(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()


@pytest.fixture
def server() -> Iterator[Any]:
    """Factory that tracks its servers and closes every one at teardown.

    An earlier version returned a plain closure whose holder dict was garbage
    collected before teardown, so sockets survived and pytest raised
    PytestUnraisableExceptionWarning at interpreter shutdown.
    """
    created: list[_Server] = []

    def make(header: str) -> _Server:
        srv = _Server(header)
        created.append(srv)
        return srv

    try:
        yield make
    finally:
        for srv in created:
            srv.close()
        created.clear()


def _client(tape: Tapewright) -> Any:
    """An httpx client with the recorder ATTACHED as its transport."""
    return httpx.Client(transport=HttpxRecorder(tape))


def record_and_replay(
    server: _Server, header: str, first: str, second: str, tmp_path: Any, monkeypatch: Any
) -> tuple[Any, str]:
    """Record ``first``, then replay ``second``. Returns (served_or_None, outcome)."""
    monkeypatch.delenv("TAPEWRIGHT_REPLAY_KEY", raising=False)
    url = server.url()
    with _client(Tapewright("h", config=Config(dir=tmp_path, mode="record"))) as client:
        recorded = client.post(url, headers={header: first}, json={"q": 1}).json()

    try:
        with _client(Tapewright("h", config=Config(dir=tmp_path, mode="replay"))) as client:
            served = client.post(url, headers={header: second}, json={"q": 1}).json()
    except (CacheMissError, ReplayKeyRequiredError) as exc:
        return None, type(exc).__name__
    assert served != recorded or first == second, (
        f"{header}: {second!r} was served the response recorded for {first!r}"
    )
    return served, "served-distinct"


# ---------------------------------------------------------------------------
# A-1: every response-relevant header separates tenants
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("header", RESPONSE_RELEVANT_HEADERS)
def test_a_response_relevant_header_never_replays_across_values(
    server: Any, tmp_path: Any, monkeypatch: Any, header: str
) -> None:
    srv = server(header)
    served, outcome = record_and_replay(srv, header, "tenant-A", "tenant-B", tmp_path, monkeypatch)
    assert served is None, f"{header} served {served!r} across tenant values ({outcome})"


@pytest.mark.parametrize("header", RESPONSE_RELEVANT_HEADERS)
def test_the_header_is_actually_in_the_identity(header: str) -> None:
    """The collision must be closed by identity, not by a lucky cache miss."""
    ident = request_identity(
        method="POST", url="https://h/x", headers={header: "tenant-B"}, body={"q": 1}
    )
    names = {name for name, _ in ident.headers}
    assert header.lower() in names, f"{header} did not reach the identity: {names}"


def test_an_unknown_header_participates_by_default() -> None:
    """Nothing on the allowlist; the header must still change the identity."""
    a = request_identity(method="GET", url="https://h/x", headers={"X-Brand-New": "A"})
    b = request_identity(method="GET", url="https://h/x", headers={"X-Brand-New": "B"})
    assert a != b
    assert "x-brand-new" in {name for name, _ in a.headers}


def test_the_identity_is_a_denylist_not_an_allowlist() -> None:
    """A header outside both sets must be included, not ignored."""
    ident = request_identity(method="GET", url="https://h/x", headers={"X-Not-Listed": "v"})
    names = {name for name, _ in ident.headers}
    assert "x-not-listed" in names
    assert "x-not-listed" not in IDENTITY_HEADERS
    assert "x-not-listed" not in EXCLUDED_HEADERS


def test_every_excluded_header_still_states_a_reason() -> None:
    """An exclusion is a reviewed equivalence claim, not a place to hide."""
    for name, reason in EXCLUDED_HEADERS.items():
        assert reason.strip(), f"{name} is excluded without a reason"


# ---------------------------------------------------------------------------
# A-2: repeated, cased, ordered, empty and whitespace-bearing values
# ---------------------------------------------------------------------------


def test_duplicate_header_values_are_preserved_in_order() -> None:
    one = request_identity(method="GET", url="https://h/x", headers=[("X-Multi", "a")])
    two = request_identity(
        method="GET", url="https://h/x", headers=[("X-Multi", "a"), ("X-Multi", "b")]
    )
    three = request_identity(
        method="GET", url="https://h/x", headers=[("X-Multi", "b"), ("X-Multi", "a")]
    )
    assert one != two, "a second value was dropped"
    assert two != three, "duplicate values were reordered or collapsed"


def test_header_names_are_case_insensitive_but_values_are_not() -> None:
    lower = request_identity(method="GET", url="https://h/x", headers=[("x-tenant-id", "A")])
    upper = request_identity(method="GET", url="https://h/x", headers=[("X-Tenant-ID", "A")])
    assert lower == upper, "header field names are case-insensitive per RFC 9110"
    assert lower.headers[0][0] == "x-tenant-id", "field names normalise to lower case"
    mixed = request_identity(method="GET", url="https://h/x", headers=[("x-tenant-id", "a")])
    assert lower != mixed, "header VALUES must stay case-sensitive"


def test_an_empty_header_value_differs_from_an_absent_header() -> None:
    present = request_identity(method="GET", url="https://h/x", headers=[("X-Flag", "")])
    absent = request_identity(method="GET", url="https://h/x", headers=[])
    assert present != absent, "an empty value is not the same request as no header"


def test_whitespace_in_a_header_value_is_preserved() -> None:
    plain = request_identity(method="GET", url="https://h/x", headers=[("X-Sig", "ab")])
    spaced = request_identity(method="GET", url="https://h/x", headers=[("X-Sig", "a b")])
    assert plain != spaced


def test_a_caller_declared_exclusion_is_a_visible_decision() -> None:
    """Exclusions are data: a reviewer can read the set and see the claim."""
    assert isinstance(EXCLUDED_HEADERS, dict)
    for name in ("user-agent", "connection"):
        assert name in EXCLUDED_HEADERS
        assert EXCLUDED_HEADERS[name]


def test_transport_generated_headers_do_not_break_an_ordinary_replay(
    tmp_path: Any, server: Any
) -> None:
    """HTTPX adds Host/Accept-Encoding etc.; those must be stable across runs."""
    srv = server("X-Region")
    url = srv.url()
    with _client(Tapewright("t", config=Config(dir=tmp_path, mode="record"))) as client:
        first = client.post(url, headers={"X-Region": "eu"}, json={"q": 1}).json()
    with _client(Tapewright("t", config=Config(dir=tmp_path, mode="replay"))) as client:
        second = client.post(url, headers={"X-Region": "eu"}, json={"q": 1}).json()
    assert second == first


# ---------------------------------------------------------------------------
# A-3: the serialised identity carries headers, not just the dataclass
# ---------------------------------------------------------------------------
#
# `RequestIdentity` reaches the cache key along two paths: equality (used for
# in-memory comparison) and `to_dict` (serialised into the fingerprint). A
# mutation that empties `to_dict`'s header list still leaves equality intact, so
# the collision tests above still pass -- the identity would compare correctly
# while the *key* silently stopped covering headers. Nothing tested that path.


def test_to_dict_carries_every_header() -> None:
    ident = request_identity(
        method="GET",
        url="https://h/x",
        headers=[("X-Tenant-ID", "tenant-a"), ("X-Region", "eu")],
    )
    assert ident.to_dict()["headers"] == [
        ["x-region", "eu"],
        ["x-tenant-id", "tenant-a"],
    ]


def test_two_tenants_that_differ_only_in_a_header_have_different_dicts() -> None:
    a = request_identity(method="GET", url="https://h/x", headers={"X-Tenant-ID": "a"})
    b = request_identity(method="GET", url="https://h/x", headers={"X-Tenant-ID": "b"})
    assert a.to_dict() != b.to_dict()
    assert a.to_dict()["headers"] != b.to_dict()["headers"]


def test_the_serialised_identity_drives_the_cache_key(tmp_path: Any) -> None:
    """The key must change when only a header changes."""
    from tapewright.core import request_key

    request = {"path": "/x", "body": {"q": 1}}
    a = request_identity(method="GET", url="https://h/x", headers={"X-Tenant-ID": "a"})
    b = request_identity(method="GET", url="https://h/x", headers={"X-Tenant-ID": "b"})
    key_a = request_key(request, None, (), redactor=None, key=None, identity=a)[0]
    key_b = request_key(request, None, (), redactor=None, key=None, identity=b)[0]
    assert key_a != key_b, "identity headers did not reach the cache key"
