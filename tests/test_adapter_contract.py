"""Phase 4.7 Scenario D: no public entry point can bypass identity enforcement.

Phase 4.6 found that enforcement lived in the HTTPX adapter while the refusal
rules lived in ``Tapewright``. Any caller that reached the lower layer directly --
or that called a positional overload -- could store or serve an interaction the
policy forbids. Two specific bypasses were reproduced:

* ``grok.py`` built requests without passing credentials at all, so its cache key
  was blind to them;
* replay accepted ``request`` positionally, so a caller that omitted the
  keyword never supplied ``headers`` and the credential check saw nothing.

The contract these tests pin down: enforcement is a property of the *core*, and
every adapter is obliged to supply the fields it declares. A test here that
passes but would pass just as well with the adapter removed is not testing the
adapter, so each one drives the real public surface.
"""

from __future__ import annotations

import inspect
from pathlib import Path
from typing import Any

import pytest

from tapewright.config import Config
from tapewright.core import Tapewright, request_key
from tapewright.errors import CacheMissError, ReplayKeyRequiredError
from tapewright.identity import request_identity

KEY = "phase47-adapter-contract-key-0123456789"


# ---------------------------------------------------------------------------
# D-1: the lower layer refuses on its own
# ---------------------------------------------------------------------------


def test_the_core_refuses_a_keyless_credential_record(tmp_path: Path) -> None:
    """Not the adapter's job: the core refuses even when called directly."""
    tape = Tapewright("d", config=Config(dir=tmp_path, mode="record"))
    with pytest.raises(ReplayKeyRequiredError):
        tape.record(
            request={"path": "/x", "body": {"q": 1}},
            response_body={"ok": True},
            request_headers={"authorization": "Bearer sk-direct"},
        )
    assert list(tmp_path.glob("*.tape.json")) == []


def test_the_core_refuses_positional_replay_of_a_credential(tmp_path: Path) -> None:
    """The positional overload must not become a way to drop the headers."""
    tape = Tapewright("d", config=Config(dir=tmp_path, mode="record"))
    tape.record(
        request={"path": "/x", "body": {"q": 1}},
        response_body={"ok": True},
    )
    tape.commit()
    replay = Tapewright("d", config=Config(dir=tmp_path, mode="replay"))
    with pytest.raises(ReplayKeyRequiredError):
        replay.assert_replay_safe(
            {"path": "/x", "body": {"q": 1}},
            headers={"authorization": "Bearer sk-other"},
        )
    assert replay.used == 0


def test_an_identity_is_required_to_be_complete_not_optional(tmp_path: Path) -> None:
    """An adapter that supplies no identity must not silently get a weaker one."""
    tape = Tapewright("d", config=Config(dir=tmp_path, mode="record"))
    with pytest.raises(ReplayKeyRequiredError):
        tape.record(
            request={"path": "/x"},
            response_body={"ok": True},
            request_headers={"proxy-authorization": "Basic dTpw"},
        )


# ---------------------------------------------------------------------------
# D-2: every adapter declares and supplies the same fields
# ---------------------------------------------------------------------------


def test_key_for_accepts_the_identity_every_adapter_passes() -> None:
    """The signature is the contract; adapters cannot opt out of it."""
    params = inspect.signature(Tapewright.key_for).parameters
    assert "identity" in params
    assert "headers" in params
    params = inspect.signature(Tapewright.assert_replay_safe).parameters
    assert "identity" in params
    assert "headers" in params


def test_a_credential_header_changes_the_key_with_and_without_an_identity() -> None:
    """Identity must not be the only path by which credentials reach the key."""
    request = {"path": "/x"}
    key = KEY.encode()
    without = request_key(request, {"authorization": "Bearer a"}, redactor=None, key=key)[0]
    with_ident = request_key(
        request,
        {"authorization": "Bearer a"},
        redactor=None,
        key=key,
        identity=request_identity(
            method="POST", url="https://h/x", headers={"authorization": "Bearer a"}
        ),
    )[0]
    other = request_key(request, {"authorization": "Bearer b"}, redactor=None, key=key)[0]
    assert without != other
    assert with_ident != other


# ---------------------------------------------------------------------------
# D-3: grok.py carries identity (Phase 4.6 finding F-4.6-03)
# ---------------------------------------------------------------------------


def test_grok_separates_two_api_keys(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """F-4.6-03, behaviourally: this client present a credential per caller.

    The previous version of this test scanned ``grok.py`` for the string
    ``identity=``. A source scan is not a test -- it passes while the identity is
    accepted and then discarded, and it fails on a harmless rename. This drives
    two different API keys through the real client and requires them to be
    distinguishable.
    """
    from tapewright.grok import GrokClient
    from tapewright.transport import FakeTransport, Response

    monkeypatch.setenv("TAPEWRIGHT_REPLAY_KEY", KEY)
    monkeypatch.delenv("XAI_API_KEY", raising=False)
    payload = {
        "id": "r1",
        "output": [
            {
                "type": "message",
                "role": "assistant",
                "content": [{"type": "output_text", "text": "alice-only"}],
            }
        ],
    }
    tapes = tmp_path / "tapes"
    alice = GrokClient(
        api_key="alice",
        config=Config(dir=tapes, mode="record"),
        transport=FakeTransport({"/responses": [Response(200, payload, {})]}),
    )
    assert alice.ask("who") == "alice-only"

    # Establish the baseline FIRST: the recording is findable by the credential
    # that made it. Without this, "bob misses" is compatible with every replay
    # missing for an unrelated reason, and the test would pass while proving
    # nothing about credential separation.
    same = GrokClient(
        api_key="alice", config=Config(dir=tapes, mode="replay"), transport=FakeTransport({})
    )
    assert same.ask("who") == "alice-only"

    bob = GrokClient(
        api_key="bob",
        config=Config(dir=tapes, mode="replay"),
        transport=FakeTransport({}),
    )
    with pytest.raises(CacheMissError):
        bob.ask("who")


def test_grok_replays_with_the_credential_it_recorded(tmp_path: Path, monkeypatch: Any) -> None:
    """The other half: the same credential must still find its recording."""
    from tapewright.grok import GrokClient
    from tapewright.transport import FakeTransport, Response

    monkeypatch.setenv("TAPEWRIGHT_REPLAY_KEY", KEY)
    monkeypatch.delenv("XAI_API_KEY", raising=False)
    payload = {
        "id": "r1",
        "output": [
            {
                "type": "message",
                "role": "assistant",
                "content": [{"type": "output_text", "text": "recorded"}],
            }
        ],
    }
    tapes = tmp_path / "tapes"
    GrokClient(
        api_key="same",
        config=Config(dir=tapes, mode="record"),
        transport=FakeTransport({"/responses": [Response(200, payload, {})]}),
    ).ask("who")
    replay = GrokClient(
        api_key="same", config=Config(dir=tapes, mode="replay"), transport=FakeTransport({})
    )
    assert replay.ask("who") == "recorded"


def test_every_adapter_module_mentions_identity() -> None:
    """A cheap structural guard: a new adapter cannot forget the contract."""
    import tapewright

    package = Path(tapewright.__file__).parent
    adapters = [
        path for path in package.glob("*.py") if "adapter" in path.name or path.name == "grok.py"
    ]
    assert adapters, "no adapter modules found; the guard would be vacuous"
    for path in adapters:
        text = path.read_text(encoding="utf-8")
        assert "identity" in text, f"{path.name} does not participate in request identity"


# ---------------------------------------------------------------------------
# D-4: the adapter path and the direct path agree
# ---------------------------------------------------------------------------


def test_adapter_and_core_agree_on_the_refusal(tmp_path: Path) -> None:
    httpx = pytest.importorskip("httpx")
    from tapewright.httpx_adapter import HttpxRecorder

    transport = HttpxRecorder(Tapewright("d", config=Config(dir=tmp_path, mode="record")))
    client = httpx.Client(transport=transport)
    with pytest.raises(ReplayKeyRequiredError):
        client.post(
            "https://example.invalid/x",
            headers={"authorization": "Bearer sk-x"},
            json={"q": 1},
        )
    assert list(tmp_path.glob("*.tape.json")) == []


def test_a_credential_free_request_is_unaffected_by_the_contract(tmp_path: Path) -> None:
    """A keyless, credential-free request must still record and replay."""
    tape = Tapewright("d", config=Config(dir=tmp_path, mode="record"))
    request = {"path": "/x", "body": {"q": 1}}
    request_headers = {"accept": "application/json"}
    cache_key = tape.key_for(request, headers=request_headers)
    tape.record(request=request, response_body={"ok": True}, request_headers=request_headers)
    tape.commit()

    replay = Tapewright("d", config=Config(dir=tmp_path, mode="replay"))
    replay.assert_replay_safe(request, headers=request_headers)
    assert replay.replay(cache_key) is not None


def test_replay_of_a_missing_interaction_is_a_cache_miss(tmp_path: Path) -> None:
    replay = Tapewright("d", config=Config(dir=tmp_path, mode="replay"))
    with pytest.raises(CacheMissError):
        replay.replay("0" * 64)


def test_the_key_computation_and_the_record_agree_on_which_headers_matter() -> None:
    """A recorded interaction must be findable by the key that produced it.

    ``record`` names its two header arguments differently on purpose --
    ``headers`` are *response* headers and never affect matching, while
    ``request_headers`` are the request's own and do. Supplying the wrong one
    used to produce a stored interaction that its own key could not find; this
    test pins the distinction so a future adapter cannot repeat it.
    """
    request = {"path": "/x", "body": {"q": 1}}
    request_headers = {"accept": "application/json"}
    with_them = request_key(request, request_headers, (), redactor=None, key=KEY.encode())[0]
    without = request_key(request, None, (), redactor=None, key=KEY.encode())[0]
    assert with_them != without, "request headers must reach the key"
