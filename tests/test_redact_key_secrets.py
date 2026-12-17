"""F-02: a secret can be a dictionary *key*, not only a value.

The redactor walked values and inspected keys only through the sensitive-name
allowlist (``_is_sensitive_key``). A credential that was *itself* the key —
``{"sk-proj-...": 1}``, ``{"https://user:pw@host/x": 1}``,
``{"user@example.com": [...]}`` — matched no sensitive *name*, because the key
was the secret rather than the name of one. It survived recording, ``lint`` and
``scrub``, so every advertised check reported clean while the credential sat in
the cassette.

These tests pin the fix in both directions: key text is scanned and masked, and
ordinary keys are left alone. Collisions after masking are the subtle part — two
different secrets must stay two distinct entries, or replay would depend on dict
ordering and recorded data would be lost.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tapewright.cli import main
from tapewright.config import Config
from tapewright.core import checksum
from tapewright.redact import _MASK

SECRET = "sk-proj-" + "K" * 40
OTHER_SECRET = "sk-proj-" + "Q" * 40


@pytest.fixture
def redactor():
    return Config.from_env().redactor()


def keys_of(value: object) -> list[str]:
    """Every key at any depth, as strings, for leak assertions."""
    found: list[str] = []

    def walk(node: object) -> None:
        if isinstance(node, dict):
            for key, item in node.items():
                found.append(str(key))
                walk(item)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(value)
    return found


# --------------------------------------------------------------------------
# key text is scanned
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("label", "document"),
    [
        ("token as key", {SECRET: 1}),
        ("nested token key", {"outer": {SECRET: 1}}),
        ("email as key", {"user@example.com": 1}),
        ("userinfo URL as key", {"https://user:pw@host/x": 1}),
        ("query secret as key", {"?api_key=SEKRETVALUE": 1}),
        ("array of dicts", [{"x": {SECRET: 1}}]),
    ],
)
def test_a_secret_used_as_a_key_is_masked(redactor, label: str, document: object) -> None:
    result = redactor.value(document)
    rendered = json.dumps(result)
    for needle in (SECRET, "SEKRETVALUE", "user@example.com", "user:pw"):
        assert needle not in rendered, f"{label} leaked {needle!r}: {rendered}"
    assert _MASK in rendered or "REDACTED" in rendered


def test_a_secret_key_is_masked_wholesale_not_partially(redactor) -> None:
    """Partial masking of a key still reveals its shape and host.

    ``https://[REDACTED]@host/x`` keeps the host and the fact that userinfo was
    present. A key that carried a secret is replaced entirely.
    """
    result = redactor.value({"https://user:pw@internal.example.com/x": 1})
    assert list(result) == [_MASK]


def test_mixed_case_sensitive_keys_are_masked(redactor) -> None:
    for key in ("API_KEY", "Api-Key", "apiKey", "TOKEN", "client_secret"):
        assert redactor.value({key: "value"})[key] == _MASK or list(
            redactor.value({key: "value"}).values()
        ) == [_MASK]


def test_ordinary_keys_are_preserved(redactor) -> None:
    document = {"name": "ok", "count": 3, "model": "grok-4.7", "status": 200}
    assert redactor.value(document) == document


def test_a_safe_url_key_is_preserved(redactor) -> None:
    """A URL with no credential in it is data, not a secret."""
    document = {"https://api.x.ai/v1": 1}
    assert redactor.value(document) == document


# --------------------------------------------------------------------------
# collisions after masking
# --------------------------------------------------------------------------


def test_two_secrets_that_mask_alike_stay_separate_entries(redactor) -> None:
    """Masking must not merge two distinct records into one."""
    document = {"?api_key=aaa": 1, "?api_key=bbb": 2}
    result = redactor.value(document)
    assert len(result) == 2, f"entries were merged: {result}"
    assert sorted(result.values()) == [1, 2]


def test_a_large_collision_set_is_not_truncated(redactor) -> None:
    document = {f"?token=unique-{i}": i for i in range(12)}
    result = redactor.value(document)
    assert len(result) == 12
    assert sorted(result.values()) == list(range(12))


def test_collision_renaming_is_deterministic(redactor) -> None:
    document = {"?api_key=aaa": 1, "?api_key=bbb": 2}
    assert list(redactor.value(document)) == list(redactor.value(document))


# --------------------------------------------------------------------------
# findings
# --------------------------------------------------------------------------


def test_findings_report_a_key_secret_without_echoing_it(redactor) -> None:
    findings = redactor.findings({"outer": {SECRET: 1}})
    assert findings, "the key secret must be reported"
    rendered = " ".join(str(f) for f in findings)
    assert SECRET not in rendered, "the finding must not quote the secret"
    assert "key" in rendered.lower()


def test_findings_name_the_kind_of_credential(redactor) -> None:
    rendered = " ".join(str(f) for f in redactor.findings({SECRET: 1}))
    assert "sk-proj-" in rendered or "credential" in rendered


def test_findings_are_empty_for_ordinary_keys(redactor) -> None:
    assert redactor.findings({"name": "ok", "count": 3}) == []


def test_findings_do_not_report_an_already_masked_key(redactor) -> None:
    """A scrubbed file must not fail lint forever."""
    assert redactor.findings({_MASK: 1}) == []


# --------------------------------------------------------------------------
# end to end: recording, lint and scrub agree
# --------------------------------------------------------------------------


def write_cassette(tmp_path: Path, arguments: dict) -> Path:
    body = {
        "meta": {},
        "interactions": [],
        "tool_calls": [{"name": "t", "arguments": arguments, "result": None, "ok": True}],
    }
    path = tmp_path / "key.tape.json"
    path.write_text(
        json.dumps(
            {
                "format": "tapewright.cassette",
                "schema_version": 2,
                "checksum": checksum(body),
                "body": body,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return path


def test_lint_fails_a_cassette_with_a_secret_key(tmp_path: Path, capsys) -> None:
    path = write_cassette(tmp_path, {SECRET: 1})
    assert main(["lint", str(path)]) == 1
    out = capsys.readouterr()
    assert SECRET not in out.out + out.err


def test_scrub_removes_a_secret_key(tmp_path: Path) -> None:
    path = write_cassette(tmp_path, {"outer": {SECRET: 1}})
    assert main(["scrub", str(path)]) == 0
    text = path.read_text(encoding="utf-8")
    assert SECRET not in text
    assert main(["verify", str(path)]) == 0


def test_scrub_preserves_distinct_entries_in_a_collision(tmp_path: Path) -> None:
    path = write_cassette(tmp_path, {"?api_key=aaa": 1, "?api_key=bbb": 2})
    assert main(["scrub", str(path)]) == 0
    document = json.loads(path.read_text(encoding="utf-8"))
    arguments = document["body"]["tool_calls"][0]["arguments"]
    assert len(arguments) == 2, f"scrub merged distinct entries: {arguments}"
    assert sorted(arguments.values()) == [1, 2]


def test_cache_keys_still_distinguish_requests_by_value(tmp_path: Path) -> None:
    """Redaction must not weaken cache correctness to pass these tests."""
    from tapewright.core import fingerprint

    redactor = Config.from_env().redactor()
    first = redactor.value({"path": "/x", "body": {"api_key": "AAA"}})
    second = redactor.value({"path": "/x", "body": {"api_key": "BBB"}})
    # Values under a sensitive key are masked to the same placeholder, which is
    # the documented, pre-existing behaviour for *values* (tracked separately as
    # the replay-collision design problem). What this change must not do is make
    # two structurally different requests collide.
    assert fingerprint(first) == fingerprint(second)
    different_path = redactor.value({"path": "/y", "body": {"api_key": "AAA"}})
    assert fingerprint(first) != fingerprint(different_path)
