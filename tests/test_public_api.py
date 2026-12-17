"""The documented convenience surface: `grok.fake` and `grok.configure`.

These exist so a reader can try an agent in a notebook with no key. They are
small, so they are easy to break by accident — hence direct tests.
"""

from __future__ import annotations

import json

import pytest

from tapewright import Config, grok
from tapewright.errors import TapewrightError

SCHEMA = {"type": "object", "properties": {"ok": {"type": "boolean"}}, "required": ["ok"]}


def test_fake_answers_with_strings():
    client = grok.fake({"q": "hello"})
    assert client.ask("anything") == "hello"


def test_fake_returns_json_objects_as_valid_json_text():
    client = grok.fake([{"ok": True}])
    assert client.json("structured?", SCHEMA) == {"ok": True}


def test_fake_accepts_raw_responses_payloads():
    payload = {
        "id": "x",
        "object": "response",
        "output": [
            {
                "type": "message",
                "role": "assistant",
                "content": [{"type": "output_text", "text": "raw"}],
            }
        ],
    }
    assert grok.fake([payload]).ask("hi") == "raw"


def test_fake_reuses_the_last_response_when_the_queue_is_exhausted():
    client = grok.fake(["only"])
    assert [client.ask("a"), client.ask("b")] == ["only", "only"]


def test_fake_rejects_nonsense():
    client = grok.fake([42])
    with pytest.raises(TapewrightError, match="unsupported fake response type"):
        client.ask("hi")


def test_configure_replaces_the_default_client_and_returns_it():
    client = grok.configure(api_key="k", transport=grok.fake(["x"]).transport)
    assert grok.client() is client


def test_reset_clears_the_default_client(monkeypatch):
    monkeypatch.setenv("TAPEWRIGHT_MODE", "replay")
    grok.configure(api_key="k")
    grok.reset()
    assert grok._default_client is None


def test_module_level_helpers_delegate_to_the_default_client(tmp_path):
    # `configure` uses the ambient mode, so pin it to live: these helpers must
    # reach the transport rather than a cassette.
    client = grok.configure(
        api_key="k",
        transport=grok.fake([json.dumps({"ok": False})]).transport,
        config=Config(dir=tmp_path, mode="live"),
    )
    assert grok.json("x", SCHEMA) == {"ok": False}
    assert grok.ask("x") == json.dumps({"ok": False})
    assert client.tape.mode == "live"
