"""Phase 4.1 N1 and N2: key classification and one URL-sanitisation policy.

**N1** — ``_is_sensitive_key`` matched a credential-sounding *suffix* against the
whole key string. A mapping key such as
``https://api.example.com/v1/x?api_key=my-api-secret`` therefore classified as
the *name* of a sensitive field, took the keep-the-key-mask-the-value branch, and
sat in the cassette in plain text through record -> lint -> scrub -> replay.
``lint`` called the file clean.

**N2** — provenance was sanitised by the same policy as everything else, but that
policy had holes of its own: userinfo inside a percent-encoded nested URL was
never visited, and an opaque fragment (``https://h/x#SECRETFRAG``) was never
inspected at all. A "provenance-only" sanitiser was explicitly rejected; there is
one policy and these tests exercise it through every entry point.

Every marker below is unique to a single test, so a leak report names exactly one
place rather than an ambiguous substring.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tapewright.cli import main
from tapewright.config import Config
from tapewright.core import Tapewright, checksum
from tapewright.grok import GrokClient
from tapewright.redact import _MASK, _is_sensitive_key
from tapewright.transport import Response


@pytest.fixture(autouse=True)
def _key_for_the_credentialed_client(replay_key):
    """This module records through `GrokClient`, which always sends a Bearer token.

    Phase 4.7 made that credential load-bearing, so the cassette needs a replay
    key. Opting in per module keeps the rest of the suite honest about the
    keyless path.
    """


@pytest.fixture
def redactor():
    return Config.from_env().redactor()


# ---------------------------------------------------------------------------
# N1: field names vs data
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "key",
    [
        "api_key",
        "API_KEY",
        "apiKey",
        "X-Api-Key",
        "refreshToken",
        "webhookSecret",
        "client_secret",
        "authorization",
    ],
)
def test_a_field_name_is_still_a_sensitive_name(key: str) -> None:
    """The narrowing must not lose the vocabulary it was built for."""
    assert _is_sensitive_key(key) is True


@pytest.mark.parametrize(
    "key",
    [
        "token_count",
        "max_tokens",
        "code: 200",
        "section-2",
        "https://api.example.com/v1/x",
    ],
)
def test_a_field_name_that_only_looks_credentialish_is_not_a_name(key: str) -> None:
    assert _is_sensitive_key(key) is False


@pytest.mark.parametrize(
    ("label", "document", "marker"),
    [
        (
            # The value ends in a credential word. That is the whole bug: the old
            # classifier matched the *suffix of the entire string*, so this key
            # looked like a sensitive field name and was kept verbatim. A marker
            # such as "N1-QUERY-MARKER" would not have exercised it.
            "query credential in a URL key",
            {"https://api.example.com/v1/x?api_key=my-api-N1-SECRET": 1},
            "N1-SECRET",
        ),
        (
            "token in a URL key",
            {"https://api.example.com/cb?access_token=N1-TOKEN-MARKER": {"ok": True}},
            "N1-TOKEN-MARKER",
        ),
        (
            "dotted host URL key",
            {"api.example.com/v1?api_key=N1-DOTTED-SECRET": 1},
            "N1-DOTTED-SECRET",
        ),
        (
            "serialized header line as key",
            {"Authorization: Bearer N1-HEADER-TOKEN": 1},
            "N1-HEADER-TOKEN",
        ),
        (
            "bare assignment as key",
            {"api_key=N1-ASSIGN-SECRET": 1},
            "N1-ASSIGN-SECRET",
        ),
        (
            "nested inside a dict and a list",
            {"a": {"b": [{"https://h/x?api_key=N1-NESTED-PASSWORD": 1}]}},
            "N1-NESTED-PASSWORD",
        ),
        (
            "mixed case parameter name",
            {"https://h/x?API_KEY=N1-MIXED-TOKEN": 1},
            "N1-MIXED-TOKEN",
        ),
        (
            "percent-encoded parameter name",
            {"https://h/x?%61pi%5Fkey=N1-ENCODED-APIKEY": 1},
            "N1-ENCODED-APIKEY",
        ),
    ],
)
def test_a_credential_bearing_key_is_masked_wholesale(
    redactor, label: str, document: object, marker: str
) -> None:
    """The key *is* the secret, so the key must go, not just its value."""
    result = redactor.value(document)
    rendered = json.dumps(result)
    assert marker not in rendered, f"{label} leaked its marker: {rendered}"
    assert _MASK in rendered


def test_an_ordinary_api_key_field_stays_usable(redactor) -> None:
    """The reason the vocabulary exists: a field named ``api_key`` must work."""
    result = redactor.value({"api_key": "value", "model": "grok-4.7"})
    assert result == {"api_key": _MASK, "model": "grok-4.7"}


def test_data_that_merely_contains_a_credential_word_is_untouched(redactor) -> None:
    """``{"code: 200": ...}`` is a status code, not an assignment."""
    document = {"code: 200": {"message": "ok"}}
    assert redactor.value(document) == document


def test_collisions_after_masking_keep_every_entry(redactor) -> None:
    """Two secrets that mask alike must stay two records, deterministically."""
    document = {
        "https://h/x?api_key=N1-COLLIDE-A": 1,
        "https://h/x?api_key=N1-COLLIDE-B": 2,
        "https://h/x?api_key=N1-COLLIDE-C": 3,
    }
    first = redactor.value(document)
    assert len(first) == 3, f"entries were merged: {first}"
    assert sorted(first.values()) == [1, 2, 3]
    assert list(redactor.value(document)) == list(first), "renaming must be deterministic"
    assert "N1-COLLIDE" not in json.dumps(first)


# ---------------------------------------------------------------------------
# N1: end to end through record -> disk -> load -> lint -> scrub -> replay
# ---------------------------------------------------------------------------


class _Transport:
    def __init__(self, text: str) -> None:
        self.text = text
        self.calls = 0

    def post_json(self, path: str, body: dict, headers: dict) -> object:
        self.calls += 1
        return Response(
            200,
            {
                "id": "resp_1",
                "output": [
                    {
                        "type": "message",
                        "role": "assistant",
                        "content": [{"type": "output_text", "text": self.text, "annotations": []}],
                    }
                ],
                "usage": {"input_tokens": 1, "output_tokens": 1},
            },
            {},
        )


def _cassette_with_key(tmp_path: Path, arguments: dict) -> Path:
    tape = Tapewright("n1", config=Config(dir=tmp_path / "tapes", mode="record"))
    tape.record(
        request={"path": "/responses", "body": {"arguments": arguments}},
        response_body={"answer": "ok"},
    )
    path = tape.commit()
    assert path is not None
    return path


def test_a_credential_bearing_key_never_reaches_disk(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A request whose *key* is a credential now needs a replay key to record at
    # all (A-4.4-02): removing it is load-bearing for identity. Redaction is what
    # this test pins, so a key is configured instead of loosening the fixture.
    monkeypatch.setenv("TAPEWRIGHT_REPLAY_KEY", "n1-n2-test-key-0123456789abcdef")
    marker = "my-api-N1-DISK-SECRET"
    path = _cassette_with_key(tmp_path, {f"https://h/x?api_key={marker}": 1})
    assert marker not in path.read_text(encoding="utf-8")


def test_lint_fails_a_cassette_that_still_has_one(tmp_path: Path, capsys) -> None:
    """A hand-edited cassette (written before the fix) must not lint clean."""
    marker = "prod-N1-LINT-TOKEN"
    path = _cassette_with_key(tmp_path, {"note": "clean"})
    document = json.loads(path.read_text(encoding="utf-8"))
    document["body"]["interactions"][0]["request"]["body"]["arguments"] = {
        f"https://h/x?api_key={marker}": 1
    }
    document["checksum"] = checksum(document["body"])
    path.write_text(json.dumps(document, indent=2), encoding="utf-8")

    assert main(["lint", str(path)]) == 1
    out = capsys.readouterr()
    assert marker not in out.out + out.err, "the finding must not quote the secret"


def test_scrub_removes_it_and_verify_passes_afterwards(tmp_path: Path) -> None:
    marker = "prod-N1-SCRUB-SECRET"
    path = _cassette_with_key(tmp_path, {"note": "clean"})
    document = json.loads(path.read_text(encoding="utf-8"))
    document["body"]["interactions"][0]["request"]["body"]["arguments"] = {
        f"https://h/x?api_key={marker}": 1
    }
    document["checksum"] = checksum(document["body"])
    path.write_text(json.dumps(document, indent=2), encoding="utf-8")

    assert main(["scrub", str(path)]) == 0
    assert marker not in path.read_text(encoding="utf-8")
    assert main(["verify", str(path)]) == 0
    assert main(["lint", str(path)]) == 0


def test_replaying_a_scrubbed_cassette_still_matches(tmp_path: Path, monkeypatch) -> None:
    """Scrubbing must not change the answer a replay produces.

    A replay key is supplied because the request carries a load-bearing
    credential: without one, recording it is refused outright (N6). The two
    findings interact, and this is the supported combination.
    """
    monkeypatch.setenv("TAPEWRIGHT_REPLAY_KEY", "n1n2-test-key-0123456789abcdef")
    tape = Tapewright("n1", config=Config(dir=tmp_path / "tapes", mode="record"))
    request = {"path": "/responses", "body": {"input": "hi", "api_key": "my-api-N1-REPLAY-SECRET"}}
    tape.record(request=request, response_body={"answer": "the recorded answer"})
    tape.commit()
    path = tmp_path / "tapes" / "n1.tape.json"
    assert "N1-REPLAY-SECRET" not in path.read_text(encoding="utf-8")

    assert main(["scrub", str(path)]) == 0
    replay = Tapewright("n1", config=Config(dir=tmp_path / "tapes", mode="replay"))
    served = replay.replay(replay.key_for(request))
    assert served.response_body == {"answer": "the recorded answer"}


# ---------------------------------------------------------------------------
# N2: provenance uses the one shared policy
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("label", "base_url", "marker", "kept"),
    [
        (
            "opaque fragment",
            "https://api.x.ai/v1#N2-FRAGMENT-MARKER",
            "N2-FRAGMENT-MARKER",
            "api.x.ai",
        ),
        (
            "userinfo",
            "https://user:N2-USERINFO-MARKER@proxy.example.com/v1",
            "N2-USERINFO-MARKER",
            "proxy.example.com",
        ),
        (
            "query credential",
            "https://api.x.ai/v1?api_key=N2-QUERY-MARKER",
            "N2-QUERY-MARKER",
            "api.x.ai",
        ),
        (
            "percent-encoded nested userinfo",
            "https://api.x.ai/v1?next=https%3A%2F%2Fu%3AN2-NESTED-MARKER%40h%2Fx",
            "N2-NESTED-MARKER",
            "api.x.ai",
        ),
        (
            "double percent-encoded nested userinfo",
            "https://api.x.ai/v1?next=https%253A%252F%252Fu%253AN2-DOUBLE-MARKER%2540h%252Fx",
            "N2-DOUBLE-MARKER",
            "api.x.ai",
        ),
        (
            "encoded nested query credential",
            "https://api.x.ai/v1?next=https%3A%2F%2Fh%2Fx%3Fapi_key%3DN2-ENCQUERY-MARKER",
            "N2-ENCQUERY-MARKER",
            "api.x.ai",
        ),
    ],
)
def test_provenance_never_contains_the_credential(
    tmp_path: Path, label: str, base_url: str, marker: str, kept: str
) -> None:
    """The serialized cassette is what is checked, not an intermediate object."""
    client = GrokClient(
        api_key="k",
        config=Config(dir=tmp_path / "tapes", mode="record"),
        transport=_Transport("hi"),
        base_url=base_url,
    )
    client.tool_call("go", {}, declarations=[])
    text = (tmp_path / "tapes" / "default.tape.json").read_text(encoding="utf-8")
    assert marker not in text, f"{label} leaked into the cassette"
    # Redaction must not destroy the provenance it is protecting.
    assert kept in text, f"{label} lost the host that makes the record useful"


def test_a_clean_base_url_is_recorded_byte_for_byte(tmp_path: Path) -> None:
    client = GrokClient(
        api_key="k",
        config=Config(dir=tmp_path / "tapes", mode="record"),
        transport=_Transport("hi"),
        base_url="https://api.x.ai/v1",
    )
    client.tool_call("go", {}, declarations=[])
    document = json.loads((tmp_path / "tapes" / "default.tape.json").read_text(encoding="utf-8"))
    assert document["body"]["meta"]["provenance"]["api"] == "https://api.x.ai/v1"


@pytest.mark.parametrize(
    "malformed",
    [
        "https://[::1:bad/v1?api_key=N2-MALFORMED-1",
        "https://h/x?a=%",
        "not a url at all #N2-MALFORMED-2",
        "https://:8080/v1",
        "https://h/x?next=%3A%2F%2F",
    ],
)
def test_a_malformed_url_does_not_crash(tmp_path: Path, malformed: str) -> None:
    client = GrokClient(
        api_key="k",
        config=Config(dir=tmp_path / "tapes", mode="record"),
        transport=_Transport("hi"),
        base_url=malformed,
    )
    client.tool_call("go", {}, declarations=[])
    assert (tmp_path / "tapes" / "default.tape.json").exists()


def test_recursion_is_bounded_and_cheap(redactor) -> None:
    """Nesting must terminate; recorded content is untrusted input."""
    import time

    deep = "https://h/?" + "a=" + "https%3A%2F%2Fh%2F%3Fa%3D" * 40
    start = time.perf_counter()
    out = redactor.value({"v": deep})
    elapsed = time.perf_counter() - start
    assert isinstance(out, dict)
    assert elapsed < 2.0, f"sanitising a deeply nested URL took {elapsed:.2f}s"


def test_lint_and_scrub_agree_on_provenance(tmp_path: Path, capsys) -> None:
    """Lint must not call clean a file that scrub would still change."""
    marker = "N2-PROVLINT-MARKER"
    tape = Tapewright("n2", config=Config(dir=tmp_path / "tapes", mode="record"))
    tape.record(request={"path": "/responses", "body": {"input": "hi"}}, response_body={"a": 1})
    path = tape.commit()
    assert path is not None

    document = json.loads(path.read_text(encoding="utf-8"))
    document["body"]["meta"]["provenance"] = {"api": f"https://h/x#{marker}"}
    document["checksum"] = checksum(document["body"])
    path.write_text(json.dumps(document, indent=2), encoding="utf-8")

    assert main(["lint", str(path)]) == 1
    out = capsys.readouterr()
    assert marker not in out.out + out.err
    assert main(["scrub", str(path)]) == 0
    assert marker not in path.read_text(encoding="utf-8")
    assert main(["lint", str(path)]) == 0


def test_scrub_does_not_restore_a_redacted_fragment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A second scrub pass is idempotent: the mask must not be decoded back."""
    # An opaque fragment is a credential carrier, so recording it is load-bearing
    # for identity and needs a key (A-4.4-02).
    monkeypatch.setenv("TAPEWRIGHT_REPLAY_KEY", "n1-n2-test-key-0123456789abcdef")
    tape = Tapewright("n2", config=Config(dir=tmp_path / "tapes", mode="record"))
    tape.record(
        request={"path": "/responses", "body": {"input": "hi", "url": "https://h/x#SECRETFRAG"}},
        response_body={"a": 1},
    )
    path = tape.commit()
    assert path is not None
    assert "SECRETFRAG" not in path.read_text(encoding="utf-8")
    before = json.loads(path.read_text(encoding="utf-8"))["body"]
    assert main(["scrub", str(path)]) == 0
    assert json.loads(path.read_text(encoding="utf-8"))["body"] == before
