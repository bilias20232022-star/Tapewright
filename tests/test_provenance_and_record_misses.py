"""F-15 and F-17: provenance redacted at write time, and ``record_misses`` works.

**F-15** — provenance was built from ``base_url`` raw and assigned straight into
the cassette, bypassing the redactor that every other section went through. A
proxy URL of the form ``https://user:password@proxy.example.com/v1`` was written
verbatim. A credential in a URL is exactly the shape the scrubber is weakest at,
so the secret never reaching the file is a stronger guarantee than a later
``scrub`` someone has to remember to run.

**F-17** — ``record_misses`` was documented in the config docstring, read from
``TAPEWRIGHT_RECORD_MISSES``, and threaded through ``wrap()``. Nothing ever read
the field, so a user who enabled it still got a ``CacheMissError``. The
documented behaviour simply did not exist.
"""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest

from tapewright.config import Config
from tapewright.core import Tapewright, _scrub_meta
from tapewright.grok import GrokClient


@pytest.fixture(autouse=True)
def _key_for_the_credentialed_client(replay_key):
    """This module records through `GrokClient`, which always sends a Bearer token.

    Phase 4.7 made that credential load-bearing, so the cassette needs a replay
    key. Opting in per module keeps the rest of the suite honest about the
    keyless path.
    """


PROXY_SECRET = "SUPERSECRET123"


# --------------------------------------------------------------------------
# F-15: provenance never contains a credential
# --------------------------------------------------------------------------


class _Transport:
    """Minimal transport: one canned body, and a record of whether it was used."""

    def __init__(self, body: dict) -> None:
        self.body = body
        self.calls = 0

    def post_json(self, path: str, body: dict, headers: dict) -> object:
        from tapewright.transport import Response

        self.calls += 1
        return Response(200, self.body, {})


def _text_body(text: str) -> dict:
    return {
        "id": "resp_1",
        "output": [
            {
                "type": "message",
                "role": "assistant",
                "content": [{"type": "output_text", "text": text, "annotations": []}],
            }
        ],
        "usage": {"input_tokens": 1, "output_tokens": 1},
    }


def record_with_proxy(tmp_path: Path, base_url: str) -> Path:
    client = GrokClient(
        api_key="k",
        config=Config(dir=tmp_path / "tapes", mode="record"),
        transport=_Transport(_text_body("hi")),
        base_url=base_url,
    )
    client.tool_call("go", {}, declarations=[])
    return tmp_path / "tapes" / "default.tape.json"


def test_a_credential_in_the_base_url_never_reaches_the_file(tmp_path: Path) -> None:
    path = record_with_proxy(tmp_path, f"https://user:{PROXY_SECRET}@proxy.example.com/v1")
    assert PROXY_SECRET not in path.read_text(encoding="utf-8")


def test_the_host_survives_so_the_record_is_still_useful(tmp_path: Path) -> None:
    """Redaction must not destroy the provenance it is protecting."""
    path = record_with_proxy(tmp_path, f"https://user:{PROXY_SECRET}@proxy.example.com/v1")
    provenance = json.loads(path.read_text(encoding="utf-8"))["body"]["meta"]["provenance"]
    assert "proxy.example.com" in provenance["api"]
    assert provenance["api"].startswith("https://")


def test_provenance_still_records_the_model_and_style(tmp_path: Path) -> None:
    path = record_with_proxy(tmp_path, "https://api.x.ai/v1")
    provenance = json.loads(path.read_text(encoding="utf-8"))["body"]["meta"]["provenance"]
    assert provenance["model"]
    assert provenance["style"] in {"responses", "chat"}


def test_a_clean_url_is_recorded_unchanged(tmp_path: Path) -> None:
    path = record_with_proxy(tmp_path, "https://api.x.ai/v1")
    provenance = json.loads(path.read_text(encoding="utf-8"))["body"]["meta"]["provenance"]
    assert provenance["api"] == "https://api.x.ai/v1"


def test_scrub_meta_also_redacts_a_credential() -> None:
    """The metadata path uses the same policy, not a weaker one."""
    config = Config()
    redactor = config.redactor()
    scrubbed = _scrub_meta({"api": f"https://u:{PROXY_SECRET}@h/v1"}, redactor)
    assert PROXY_SECRET not in json.dumps(scrubbed)


# --------------------------------------------------------------------------
# F-17: record_misses is honoured, and off by default
# --------------------------------------------------------------------------


def seed_cassette(tmp_path: Path) -> Path:
    tape = Tapewright("default", config=Config(dir=tmp_path / "tapes", mode="record"))
    tape.set_mode("record")
    tape.record(
        request={"path": "/responses", "body": {"model": "grok-4.7", "n": 0}},
        response_body={"answer": "recorded"},
    )
    tape.commit()
    return tmp_path / "tapes" / "default.tape.json"


def test_a_miss_still_raises_when_record_misses_is_off(tmp_path: Path) -> None:
    """The default must remain strict: no hidden network calls in replay."""
    from tapewright.errors import CacheMissError

    seed_cassette(tmp_path)
    transport = _Transport(_text_body("from-live"))
    client = GrokClient(
        api_key="k",
        config=Config(dir=tmp_path / "tapes", mode="replay"),
        transport=transport,
        model="a-different-model",
    )
    with pytest.raises(CacheMissError):
        client.tool_call("go", {}, declarations=[])
    assert transport.calls == 0, "replay must not touch the network by default"


def test_record_misses_falls_through_to_the_live_api(tmp_path: Path) -> None:
    seed_cassette(tmp_path)
    transport = _Transport(_text_body("from-live"))
    client = GrokClient(
        api_key="k",
        config=Config(dir=tmp_path / "tapes", mode="replay", record_misses=True),
        transport=transport,
        model="a-different-model",
    )
    assert client.tool_call("go", {}, declarations=[]) == "from-live"
    assert transport.calls == 1


def test_record_misses_persists_the_new_interaction(tmp_path: Path) -> None:
    """Recording into memory and dropping it at exit is worse than not recording."""
    seed_cassette(tmp_path)
    path = tmp_path / "tapes" / "default.tape.json"
    before = len(json.loads(path.read_text(encoding="utf-8"))["body"]["interactions"])

    client = GrokClient(
        api_key="k",
        config=Config(dir=tmp_path / "tapes", mode="replay", record_misses=True),
        transport=_Transport(_text_body("from-live")),
        model="a-different-model",
    )
    assert client.tool_call("go", {}, declarations=[]) == "from-live"

    document = json.loads(path.read_text(encoding="utf-8"))
    assert len(document["body"]["interactions"]) == before + 1
    assert "from-live" in json.dumps(document)


def test_record_misses_is_read_from_the_environment(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv("TAPEWRIGHT_RECORD_MISSES", "1")
    config = Config.from_env(dir=tmp_path)
    assert config.record_misses is True


def test_record_misses_defaults_to_false(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.delenv("TAPEWRIGHT_RECORD_MISSES", raising=False)
    assert Config.from_env(dir=tmp_path).record_misses is False


def test_a_replay_hit_does_not_call_the_live_api_even_with_record_misses(tmp_path: Path) -> None:
    """The option must not turn a normal replay into a network round trip."""
    seed_cassette(tmp_path)
    transport = _Transport(_text_body("should-not-be-used"))
    tape = Tapewright("default", config=Config(dir=tmp_path / "tapes", mode="replay"))
    tape.config = replace(tape.config, record_misses=True)
    assert tape.replay(tape.key_for({"path": "/responses", "body": {"model": "grok-4.7", "n": 0}}))
    assert transport.calls == 0
