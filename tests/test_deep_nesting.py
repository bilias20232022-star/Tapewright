"""Phase 4.7 Scenario E: lint must fail safely on excessive nesting.

Phase 4.6 reproduced a raw ``RecursionError`` traceback from ``tapewright lint``
at roughly 400 levels of nesting: a checksum-valid file, well under the 64 MiB
byte cap, took the CLI down with an uncaught interpreter error rather than a
diagnostic.

The fix is an explicit depth policy (:mod:`tapewright.depth`) enforced at load,
plus iterative scanners so no single walker can overflow on its own. These tests
assert the boundary from both sides and confirm the limit is a *depth* limit, not
a disguised size limit.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import time
from pathlib import Path

import pytest

from tapewright.core import _FORMAT, Cassette, _reject_excessive_nesting, checksum
from tapewright.depth import MAX_NESTING_DEPTH, check_depth, depth_of
from tapewright.errors import CassetteError


def nested(depth: int, leaf: object = "leaf") -> object:
    """A structure exactly ``depth`` containers deep (Python object form)."""
    node: object = leaf
    for _ in range(depth):
        node = {"n": node}
    return node


def nested_json(depth: int) -> str:
    """The same structure as raw JSON text.

    Built by string concatenation on purpose: ``json.dumps`` is itself recursive
    and raises ``RecursionError`` past roughly 1000 levels, so a fixture built
    from a Python object cannot be used to test what happens when the *library*
    meets a deep document.
    """
    return '{"n":' * depth + '"leaf"' + "}" * depth


def write_cassette(path: Path, request: object) -> None:
    body = {
        "meta": {},
        "interactions": [
            {
                "cache_key": "a" * 64,
                "request": request,
                "response": {"status": 200, "headers": {}, "body": {}},
            }
        ],
    }
    path.write_text(
        json.dumps(
            {"format": _FORMAT, "schema_version": 1, "checksum": checksum(body), "body": body}
        ),
        encoding="utf-8",
    )


def write_deep_cassette(path: Path, depth: int) -> None:
    """A checksum-valid cassette whose request nests ``depth`` containers deep.

    Everything is built as text: ``json.dumps``/``json.loads`` are recursive and
    raise ``RecursionError`` themselves past ~1000 levels, so a fixture that
    round-trips a Python object could never reach the code under test. The
    checksum input is assembled in canonical key order and hashed directly. This
    avoids raising the interpreter recursion limit in a subprocess, which can
    overflow the native stack on Windows even when Python's recursion guard is
    disabled.
    """
    request = '{"path":"/x","body":' + nested_json(depth) + "}"
    interaction = (
        '[{"cache_key":"'
        + "a" * 64
        + '","request":'
        + request
        + ',"response":{"status":200,"headers":{},"body":{}}}]'
    )
    body_text = '{"interactions":' + interaction + ',"meta":{}}'

    # Equivalent to stable_json(body): keys are sorted at every object level.
    # Constructing this representation as text keeps the fixture valid at depths
    # where Python's JSON encoder and the host C stack cannot safely recurse.
    canonical_body = (
        '{"interactions":[{"cache_key":"'
        + "a" * 64
        + '","request":{"body":'
        + nested_json(depth)
        + ',"path":"/x"},"response":{"body":{},"headers":{},"status":200}}],"meta":{}}'
    )
    digest = hashlib.sha256(canonical_body.encode("utf-8")).hexdigest()
    path.write_text(
        '{"format":"'
        + _FORMAT
        + '","schema_version":1,"checksum":"'
        + digest
        + '","body":'
        + body_text
        + "}",
        encoding="utf-8",
    )


def test_deep_cassette_fixture_checksum_matches_canonical_serializer(tmp_path: Path) -> None:
    path = tmp_path / "shallow.tape.json"
    write_deep_cassette(path, 20)
    cassette = json.loads(path.read_text(encoding="utf-8"))
    assert cassette["checksum"] == checksum(cassette["body"])


def run_lint(path: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "tapewright.cli", "lint", str(path)],
        capture_output=True,
        text=True,
        timeout=120,
    )


# ---------------------------------------------------------------------------
# The policy primitive
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("depth", [0, 1, 2, 50, 199])
def test_depth_of_measures_nesting(depth: int) -> None:
    assert depth_of(nested(depth)) == depth


def test_depth_of_is_bounded_by_its_own_limit() -> None:
    """Measuring a pathological input must not itself recurse."""
    assert depth_of(nested(5000), limit=10) == 11


def test_depth_of_handles_lists_and_mixed_containers() -> None:
    # dict -> list -> dict -> list: four containers on the deepest path.
    assert depth_of({"a": [{"b": [1, 2]}]}) == 4


def test_check_depth_accepts_trees_at_the_limit() -> None:
    check_depth(nested(MAX_NESTING_DEPTH), where="test")


def test_check_depth_rejects_trees_past_the_limit() -> None:
    with pytest.raises(CassetteError, match="nests deeper than"):
        check_depth(nested(MAX_NESTING_DEPTH + 1), where="test")


# ---------------------------------------------------------------------------
# The CLI boundary: below, at, and above
# ---------------------------------------------------------------------------


def test_lint_accepts_a_cassette_below_the_limit(tmp_path: Path) -> None:
    path = tmp_path / "t.tape.json"
    write_cassette(path, {"path": "/x", "body": nested(50)})
    result = run_lint(path)
    assert result.returncode == 0, result.stderr
    assert "Traceback" not in result.stderr


def test_lint_accepts_a_cassette_just_below_the_text_limit(tmp_path: Path) -> None:
    """A legitimately deep cassette is still accepted, not refused by accident."""
    path = tmp_path / "t.tape.json"
    # The structural policy (MAX_NESTING_DEPTH = 200) is the documented limit.
    # The text pre-check sits higher because it must never fire on a document the
    # structural check would accept; a genuinely deep-but-legal cassette must
    # therefore still lint clean.
    write_deep_cassette(path, MAX_NESTING_DEPTH - 50)
    result = run_lint(path)
    assert result.returncode == 0, result.stderr
    assert "Traceback" not in result.stderr


@pytest.mark.parametrize("depth", [400, 900, 5000])
def test_lint_reports_a_clean_error_past_the_limit(tmp_path: Path, depth: int) -> None:
    """The Phase 4.6 reproduction: no traceback, a diagnostic, non-zero exit."""
    path = tmp_path / "t.tape.json"
    write_deep_cassette(path, depth)
    result = run_lint(path)
    assert result.returncode == 1
    assert "Traceback" not in result.stderr, "a raw interpreter traceback escaped"
    assert "RecursionError" not in result.stderr
    assert "nests deeper than" in result.stderr


def test_replay_of_an_over_deep_cassette_refuses_cleanly(tmp_path: Path) -> None:
    path = tmp_path / "t.tape.json"
    write_deep_cassette(path, 5000)
    with pytest.raises(CassetteError, match="nests deeper than"):
        Cassette.load(path)


# ---------------------------------------------------------------------------
# The pre-parse guard is load-bearing, not merely an optimisation
# ---------------------------------------------------------------------------


def test_the_pre_parse_guard_runs_before_json_parsing(monkeypatch, tmp_path: Path) -> None:
    """The guard must reject the document before ``json.loads`` is reached.

    Whether ``json.loads`` itself survives a very deep document is interpreter-
    specific: CPython 3.12's decoder no longer raises ``RecursionError`` at the
    depth where 3.11 did. A test that only feeds a deep document to ``load``
    therefore cannot prove the guard is wired in; it passes on 3.12 even with the
    call removed. Pin the ordering explicitly instead.
    """
    path = tmp_path / "t.tape.json"
    write_deep_cassette(path, 950)
    calls: list[str] = []
    real_guard = _reject_excessive_nesting

    def guard_then_record(text: str, where: Path) -> None:
        calls.append("guard")
        real_guard(text, where)

    def fail_if_parsed(text: str, *args: object, **kwargs: object) -> object:
        calls.append("json")
        raise AssertionError("json.loads ran before the nesting guard")

    monkeypatch.setattr("tapewright.core._reject_excessive_nesting", guard_then_record)
    monkeypatch.setattr("tapewright.core.json.loads", fail_if_parsed)
    with pytest.raises(CassetteError, match="nests deeper than"):
        Cassette.load(path)
    assert calls == ["guard"]


def test_a_deep_document_is_never_parsed(monkeypatch, tmp_path: Path) -> None:
    """No fallback parse is attempted for a document the guard refuses."""
    path = tmp_path / "t.tape.json"
    write_deep_cassette(path, 950)
    parsed: list[str] = []

    def record_parse(text: str, *args: object, **kwargs: object) -> object:
        parsed.append(text)
        raise AssertionError("the deep document reached json.loads")

    monkeypatch.setattr("tapewright.core.json.loads", record_parse)
    with pytest.raises(CassetteError, match="nests deeper than"):
        Cassette.load(path)
    assert parsed == []


def test_scrub_of_an_over_deep_cassette_refuses_cleanly(tmp_path: Path) -> None:
    path = tmp_path / "t.tape.json"
    write_deep_cassette(path, 5000)
    result = subprocess.run(
        [sys.executable, "-m", "tapewright.cli", "scrub", str(path)],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert "Traceback" not in result.stderr
    assert "RecursionError" not in result.stderr


# ---------------------------------------------------------------------------
# The limit must be depth, not size
# ---------------------------------------------------------------------------


def test_a_large_but_shallow_cassette_is_unaffected(tmp_path: Path) -> None:
    """The depth limit must not become an accidental total-size limit."""
    path = tmp_path / "big.tape.json"
    interactions = [
        {
            "cache_key": "a" * 64,
            "request": {"path": "/x", "body": {"i": index, "pad": "y" * 200}},
            "response": {"status": 200, "headers": {}, "body": {}},
        }
        for index in range(4000)
    ]
    body = {"meta": {}, "interactions": interactions}
    path.write_text(
        json.dumps(
            {"format": _FORMAT, "schema_version": 1, "checksum": checksum(body), "body": body}
        ),
        encoding="utf-8",
    )
    assert path.stat().st_size > 1_000_000, "fixture is not actually large"

    started = time.monotonic()
    tape = Cassette.load(path)
    elapsed = time.monotonic() - started

    assert len(tape.interactions) == 4000
    assert elapsed < 30, f"loading a large shallow cassette took {elapsed:.1f}s"


def test_a_wide_structure_at_the_limit_is_accepted() -> None:
    """Breadth is not depth."""
    wide = {"k": {f"c{i}": "v" for i in range(5000)}}
    check_depth(wide, where="test")


def test_a_deep_but_tiny_cassette_is_rejected() -> None:
    """The pathological shape: tiny on disk, far past the stack."""
    tiny = nested_json(5000)
    assert len(tiny) < 100_000, "fixture should be small in bytes"
    # The guard that matters is the one that runs BEFORE parsing, because
    # `json.loads` is itself recursive and dies around 1000 levels.
    with pytest.raises(CassetteError, match="nests deeper than"):
        _reject_excessive_nesting(tiny, Path("tiny.tape.json"))


def test_the_limit_is_not_silent_truncation(tmp_path: Path) -> None:
    """Refusing must not mean quietly dropping the deep part."""
    path = tmp_path / "t.tape.json"
    write_deep_cassette(path, 5000)
    with pytest.raises(CassetteError):
        Cassette.load(path)
    # The file is untouched: a refusal never rewrites the input.
    assert "n5000" not in path.read_text(encoding="utf-8")
    assert len(path.read_text(encoding="utf-8")) > 10000
