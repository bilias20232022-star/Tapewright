"""A-4.4-01: canonical HTTP request identity.

The audited defect was a request key of ``{method, path, body}``, under which a
request to ``beta.evil.example`` replayed the response recorded for
``alpha.example``. These tests pin the identity model itself first, then drive the
whole record/replay path against a deterministic local server, because a unit test
of a canonicaliser can pass while the adapter still ignores it.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from tapewright.config import Config
from tapewright.core import Tapewright
from tapewright.errors import CacheMissError, ReplayKeyRequiredError
from tapewright.httpx_adapter import HttpxRecorder
from tapewright.identity import identity_from_request_key, request_identity

httpx = pytest.importorskip("httpx")

BODY = {
    "id": "resp_1",
    "output": [
        {
            "type": "message",
            "role": "assistant",
            "content": [{"type": "output_text", "text": "RECORDED"}],
        }
    ],
}


# ---------------------------------------------------------------------------
# The identity model
# ---------------------------------------------------------------------------


def ident(**kwargs):
    base = {"method": "POST", "url": "https://h.example/v1/x", "headers": {}}
    base.update(kwargs)
    return request_identity(**base)


#: Each dimension is its own case on purpose: a single loop around all eight
#: reports one failure whether one dimension regressed or all of them did, so the
#: mutation that deletes ``scheme`` from the identity would look exactly like the
#: one that deletes ``query``. Split, each mutation kills a distinct set.
_IDENTITY_DIMENSIONS = {
    "method": lambda: ident(method="GET"),
    "scheme": lambda: ident(url="http://h.example/v1/x"),
    "host": lambda: ident(url="https://other.example/v1/x"),
    "port": lambda: ident(url="https://h.example:8443/v1/x"),
    "path": lambda: ident(url="https://h.example/v1/y"),
    "query": lambda: ident(url="https://h.example/v1/x?a=1"),
    "body": lambda: ident(body={"a": 1}),
    "header": lambda: ident(headers={"x-tenant-id": "B"}),
}


@pytest.mark.parametrize("dimension", sorted(_IDENTITY_DIMENSIONS))
def test_every_response_relevant_component_changes_the_identity(dimension: str) -> None:
    """A dimension that does not change identity is an equivalence claim."""
    base = ident()
    variant = _IDENTITY_DIMENSIONS[dimension]()
    assert variant != base, f"{dimension} did not change the identity"
    assert variant.to_dict() != base.to_dict(), dimension


def test_host_case_is_the_only_case_folding() -> None:
    """RFC 3986 §6.2.2.1: the authority is case-insensitive, nothing else is."""
    assert ident(url="https://H.EXAMPLE/v1/x") == ident(url="https://h.example/v1/x")
    # Path and query values are case-sensitive.
    assert ident(url="https://h.example/V1/x") != ident(url="https://h.example/v1/x")
    assert ident(url="https://h.example/v1/x?a=A") != ident(url="https://h.example/v1/x?a=a")


def test_query_pairs_are_never_sorted() -> None:
    """``?a=1&a=2`` and ``?a=2&a=1`` differ for a first-value-wins server."""
    first = ident(url="https://h.example/v1/x?a=1&a=2")
    second = ident(url="https://h.example/v1/x?a=2&a=1")
    assert first != second
    # And ordinary ordering is preserved too.
    assert ident(url="https://h.example/v1/x?b=2&a=1") != ident(
        url="https://h.example/v1/x?a=1&b=2"
    )


def test_empty_value_and_absent_parameter_are_different_requests() -> None:
    assert ident(url="https://h.example/x?a=") != ident(url="https://h.example/x")
    assert ident(url="https://h.example/x?a") != ident(url="https://h.example/x")


def test_percent_encoding_and_plus_are_not_normalised() -> None:
    """Decoding or mapping ``+`` to a space merges requests a server distinguishes."""
    assert ident(url="https://h.example/x?a=%2F") != ident(url="https://h.example/x?a=/")
    assert ident(url="https://h.example/x?a=1+2") != ident(url="https://h.example/x?a=1%202")


def test_idna_form_is_preserved_rather_than_resolved() -> None:
    unicode_host = ident(url="https://bücher.example/x")
    punycode_host = ident(url="https://xn--bcher-kva.example/x")
    assert unicode_host != punycode_host
    assert unicode_host.host == "bücher.example"


def test_ipv4_and_ipv6_authorities_are_distinct() -> None:
    v4 = ident(url="https://127.0.0.1/x")
    v6 = ident(url="https://[::1]/x")
    assert v4 != v6
    assert v6.host == "[::1]"


def test_explicit_and_default_ports_stay_distinct() -> None:
    """Same origin, but this library makes no need to collapse them."""
    assert ident(url="https://h.example/x") != ident(url="https://h.example:443/x")


def test_duplicate_headers_are_preserved_in_order() -> None:
    one = ident(headers=[("accept", "a"), ("accept", "b")])
    two = ident(headers=[("accept", "b"), ("accept", "a")])
    assert one != two
    # And a mapping cannot express the duplicate at all.
    assert one != ident(headers={"accept": "a"})


def test_userinfo_is_never_part_of_the_identity() -> None:
    """A credential in the URL must not enter an unkeyed digest."""
    plain = ident(url="https://h.example/x")
    secret = ident(url="https://user:pw@h.example/x")
    assert plain == secret
    assert secret.secret_bearing is True
    assert plain.secret_bearing is False


def test_userinfo_never_appears_in_the_identity_dict() -> None:
    rendered = json.dumps(ident(url="https://user:s3cret@h.example/x?k=v").to_dict())
    assert "s3cret" not in rendered
    assert "user" not in rendered


def test_caller_identity_headers_are_not_request_identity() -> None:
    """Bearer rotation must not invalidate a cassette; it is keyed, not per-request."""
    assert ident(headers={"authorization": "Bearer a"}) == ident(
        headers={"authorization": "Bearer b"}
    )
    assert ident(headers={"cookie": "s=1"}) == ident(headers={"cookie": "s=2"})


def test_tracing_headers_are_not_request_identity() -> None:
    assert ident(headers={"x-request-id": "1"}) == ident(headers={"x-request-id": "2"})


def test_tenant_headers_are_request_identity() -> None:
    assert ident(headers={"x-tenant-id": "A"}) != ident(headers={"x-tenant-id": "B"})
    assert ident(headers={"openai-organization": "A"}) != ident(
        headers={"openai-organization": "B"}
    )


def test_a_header_absent_from_the_allowlist_still_changes_nothing_silently() -> None:
    """The allowlist is the identity; anything outside it is a declared exclusion.

    This test documents the *design boundary* rather than claiming safety: a
    response-affecting header that nobody listed is an equivalence. The set is
    small and reviewable (``identity.EXCLUDED_HEADERS`` documents each reason), and
    the local-server tests below prove the listed ones are enforced.
    """
    from tapewright.identity import EXCLUDED_HEADERS, IDENTITY_HEADERS

    assert not (IDENTITY_HEADERS & set(EXCLUDED_HEADERS)), "a header cannot be both"
    # Every exclusion states a reason; an empty reason would be an oversight
    # dressed up as a decision.
    for name, reason in EXCLUDED_HEADERS.items():
        assert reason.strip(), name


def test_stored_envelope_round_trips_to_an_identity() -> None:
    original = ident(url="https://h.example:8443/v1/x?q=1", headers={"accept": "application/json"})
    rebuilt = identity_from_request_key(original.to_dict())
    assert rebuilt.to_dict() == original.to_dict()


# ---------------------------------------------------------------------------
# End to end: a deterministic local server
# ---------------------------------------------------------------------------


class _Server:
    """Answers differently on every dimension the auditor asked about."""

    def __init__(self) -> None:
        self.seen: list[tuple] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):  # keep pytest output clean
                pass

            def do_POST(self):
                length = int(self.headers.get("content-length", 0))
                raw = self.rfile.read(length) if length else b"{}"
                record = (
                    self.path,
                    self.headers.get("host", ""),
                    self.headers.get("x-tenant-id", ""),
                    self.headers.get("accept-language", ""),
                    self.headers.get("x-api-key", ""),
                    raw.decode("utf-8", "replace"),
                )
                outer.seen.append(record)
                answer = f"DATA|{'|'.join(str(part) for part in record)}"
                payload = json.dumps(
                    {
                        "id": "r",
                        "output": [
                            {
                                "type": "message",
                                "content": [{"type": "output_text", "text": answer}],
                            }
                        ],
                    }
                ).encode()
                self.send_response(200)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        self.httpd = HTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self) -> _Server:
        self.thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()

    @property
    def base(self) -> str:
        return f"http://127.0.0.1:{self.port}"


def _call(transport: HttpxRecorder, url: str, *, headers: dict[str, str] | None = None):
    request = httpx.Request("POST", url, json={"model": "m", "input": "hello"})
    for name, value in (headers or {}).items():
        request.headers[name] = value
    return transport.handle_request(request)


def _tape(tmp_path: Path, mode: str, name: str = "sdk") -> Tapewright:
    return Tapewright(name, config=Config(dir=tmp_path, mode=mode))


def test_a_different_origin_is_never_served_another_origin_recording(tmp_path: Path) -> None:
    """The exact audited reproduction: alpha recorded, beta replayed."""
    with _Server() as server:
        recorder = HttpxRecorder(_tape(tmp_path, "record"))
        _call(recorder, f"{server.base}/v1/responses")

        replayer = HttpxRecorder(_tape(tmp_path, "replay"))
        # Same server, a different host spelling: the port is the only difference
        # available locally, so use it — it is the same authority dimension.
        with pytest.raises(CacheMissError):
            _call(replayer, f"http://localhost:{server.port}/v1/responses")


def test_a_different_path_is_not_served_the_other_path_recording(tmp_path: Path) -> None:
    with _Server() as server:
        recorder = HttpxRecorder(_tape(tmp_path, "record"))
        _call(recorder, f"{server.base}/v1/responses")
        replayer = HttpxRecorder(_tape(tmp_path, "replay"))
        with pytest.raises(CacheMissError):
            _call(replayer, f"{server.base}/v1/embeddings")


def test_a_different_query_is_not_served(tmp_path: Path) -> None:
    with _Server() as server:
        recorder = HttpxRecorder(_tape(tmp_path, "record"))
        _call(recorder, f"{server.base}/v1/responses?tenant=A")
        replayer = HttpxRecorder(_tape(tmp_path, "replay"))
        with pytest.raises(CacheMissError):
            _call(replayer, f"{server.base}/v1/responses?tenant=B")
        # …while the original still replays.
        served = _call(replayer, f"{server.base}/v1/responses?tenant=A")
        assert "tenant=A" in served.json()["output"][0]["content"][0]["text"]


def test_a_different_tenant_header_is_not_served(tmp_path: Path) -> None:
    with _Server() as server:
        recorder = HttpxRecorder(_tape(tmp_path, "record"))
        _call(recorder, f"{server.base}/v1/responses", headers={"x-tenant-id": "ACCOUNT-A"})
        replayer = HttpxRecorder(_tape(tmp_path, "replay"))
        with pytest.raises(CacheMissError):
            _call(replayer, f"{server.base}/v1/responses", headers={"x-tenant-id": "ACCOUNT-B"})
        served = _call(
            replayer, f"{server.base}/v1/responses", headers={"x-tenant-id": "ACCOUNT-A"}
        )
        assert "ACCOUNT-A" in served.json()["output"][0]["content"][0]["text"]


def test_a_var_header_is_not_served_across_its_variants(tmp_path: Path) -> None:
    with _Server() as server:
        recorder = HttpxRecorder(_tape(tmp_path, "record"))
        _call(recorder, f"{server.base}/v1/responses", headers={"accept-language": "en"})
        replayer = HttpxRecorder(_tape(tmp_path, "replay"))
        with pytest.raises(CacheMissError):
            _call(replayer, f"{server.base}/v1/responses", headers={"accept-language": "fr"})


def test_a_different_body_is_not_served(tmp_path: Path) -> None:
    with _Server() as server:
        recorder = HttpxRecorder(_tape(tmp_path, "record"))
        _call(recorder, f"{server.base}/v1/responses")
        replayer = HttpxRecorder(_tape(tmp_path, "replay"))
        request = httpx.Request(
            "POST", f"{server.base}/v1/responses", json={"model": "m", "input": "different"}
        )
        with pytest.raises(CacheMissError):
            replayer.handle_request(request)


def test_the_recorded_request_carries_its_origin(tmp_path: Path) -> None:
    """A cassette that cannot say where a request went cannot audit itself."""
    with _Server() as server:
        recorder = HttpxRecorder(_tape(tmp_path, "record"))
        _call(recorder, f"{server.base}/v1/responses?tenant=A", headers={"x-tenant-id": "A"})
        document = json.loads((tmp_path / "sdk.tape.json").read_text(encoding="utf-8"))
        stored = document["body"]["interactions"][0]["request"]
        assert stored["scheme"] == "http"
        assert stored["host"] == "127.0.0.1"
        assert stored["port"] == str(server.port)
        assert stored["query"] == "tenant=A"
        assert ["x-tenant-id", "A"] in stored["headers"]


def test_a_query_credential_without_a_key_refuses_before_writing(tmp_path: Path) -> None:
    """The stored envelope carries the query, so it is credential-bearing.

    Two controls apply at once here: the credential must not be *persisted*, and a
    request whose identity depends on it cannot be *replayed correctly* without a
    key. Refusing before any write satisfies both.
    """
    with _Server() as server:
        recorder = HttpxRecorder(_tape(tmp_path, "record"))
        with pytest.raises(ReplayKeyRequiredError):
            _call(recorder, f"{server.base}/v1/responses?api_key=TENANT-A-SECRET")
        assert not (tmp_path / "sdk.tape.json").exists()


def test_no_credential_reaches_the_cassette_through_the_identity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The identity is stored, so it must be redacted like everything else."""
    monkeypatch.setenv("TAPEWRIGHT_REPLAY_KEY", "identity-test-key-0123456789abcdef")
    with _Server() as server:
        recorder = HttpxRecorder(_tape(tmp_path, "record"))
        _call(recorder, f"{server.base}/v1/responses?api_key=TENANT-A-SECRET")
        text = (tmp_path / "sdk.tape.json").read_text(encoding="utf-8")
        assert "TENANT-A-SECRET" not in text
        # …and the redaction is visible, so the cassette still shows a query existed.
        assert "[REDACTED]" in text
        # The stored query is what makes the recording auditable.
        document = json.loads(text)
        assert document["body"]["interactions"][0]["request"]["query"] == "api_key=[REDACTED]"


def test_a_url_credential_without_a_replay_key_refuses_to_record(tmp_path: Path) -> None:
    """A userinfo credential is excluded from the identity, so only a key can help."""
    with _Server() as server:
        recorder = HttpxRecorder(_tape(tmp_path, "record"))
        with pytest.raises(ReplayKeyRequiredError):
            _call(recorder, f"http://user:pw@127.0.0.1:{server.port}/v1/responses")
        assert not (tmp_path / "sdk.tape.json").exists(), "a refused record wrote a cassette"


def test_a_url_credential_records_and_replays_with_a_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TAPEWRIGHT_REPLAY_KEY", "identity-test-key-0123456789abcdef")
    with _Server() as server:
        url = f"http://user:tenant-a@127.0.0.1:{server.port}/v1/responses"
        recorder = HttpxRecorder(_tape(tmp_path, "record"))
        _call(recorder, url)
        text = (tmp_path / "sdk.tape.json").read_text(encoding="utf-8")
        assert "tenant-a" not in text
        replayer = HttpxRecorder(_tape(tmp_path, "replay"))
        served = _call(replayer, url)
        assert served.status_code == 200
        # A different userinfo is a different key, so it is a miss, not a wrong answer.
        with pytest.raises(CacheMissError):
            _call(replayer, f"http://user:tenant-b@127.0.0.1:{server.port}/v1/responses")
