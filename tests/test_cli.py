"""CLI behaviour, including the failure paths CI depends on."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tapewright import cli
from tapewright.cli import main
from tapewright.config import Config
from tapewright.core import Tapewright, checksum

from .conftest import message


def make_cassette(tmp_path: Path, name: str = "demo") -> Path:
    tape = Tapewright(name, config=Config(dir=tmp_path, mode="record"))
    tape.provenance = {"api": "https://api.x.ai/v1", "model": "grok-4.7", "style": "responses"}
    tape.record(
        request={"path": "/responses", "body": {"model": "grok-4.7", "input": "hi"}},
        response_body=message("hello from the recording"),
    )
    path = tape.commit()
    assert path is not None
    return path


def test_inspect_human_output(tmp_path: Path, capsys):
    path = make_cassette(tmp_path)
    assert main(["inspect", str(path)]) == 0
    out = capsys.readouterr().out
    assert "interactions: 1" in out
    assert "checksum:     valid" in out
    assert "hello from the recording" in out
    assert "grok-4.7" in out


def test_inspect_json_output(tmp_path: Path, capsys):
    path = make_cassette(tmp_path)
    assert main(["inspect", str(path), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["checksum_valid"] is True
    assert payload["interactions"][0]["model"] == "grok-4.7"
    assert payload["meta"]["provenance"]["style"] == "responses"


def test_verify_accepts_good_cassette(tmp_path: Path, capsys):
    path = make_cassette(tmp_path)
    assert main(["verify", str(path)]) == 0
    assert "ok" in capsys.readouterr().out


def test_verify_fails_on_tampering(tmp_path: Path):
    path = make_cassette(tmp_path)
    document = json.loads(path.read_text(encoding="utf-8"))
    document["body"]["interactions"][0]["response"]["body"]["output"][0]["content"][0]["text"] = "x"
    path.write_text(json.dumps(document), encoding="utf-8")
    assert main(["verify", str(path)]) == 1


def test_lint_flags_leaked_secret(tmp_path: Path):
    path = make_cassette(tmp_path)
    document = json.loads(path.read_text(encoding="utf-8"))
    document["body"]["interactions"][0]["request"]["body"]["leak"] = (
        "xai-abcdefghijklmnopqrstuvwxyz0123"
    )
    path.write_text(json.dumps(document), encoding="utf-8")
    assert main(["lint", str(path)]) == 1


def test_lint_reports_missing_provenance(tmp_path: Path, capsys):
    tape = Tapewright("bare", config=Config(dir=tmp_path, mode="record"))
    tape.record(request={"path": "/responses", "body": {}}, response_body=message("x"))
    path = tape.commit()
    assert path is not None
    assert main(["lint", str(path)]) == 0  # warning only
    assert "provenance" in capsys.readouterr().out
    assert main(["lint", str(path), "--fail-on", "any"]) == 1


def test_lint_clean_cassette_passes(tmp_path: Path, capsys):
    path = make_cassette(tmp_path)
    assert main(["lint", str(path)]) == 0
    assert "ok" in capsys.readouterr().out


def test_scrub_rewrites_secrets(tmp_path: Path):
    """A *sound* cassette containing a secret is scrubbed and re-sealed.

    The secret is injected and the checksum re-sealed first, so the file is
    internally consistent before scrub runs. An inconsistent file is the case
    scrub must refuse (see test_scrub_refuses_to_launder_a_tampered_cassette).
    """
    path = make_cassette(tmp_path)
    document = json.loads(path.read_text(encoding="utf-8"))
    document["body"]["interactions"][0]["response"]["body"]["output"][0]["content"][0]["text"] = (
        "token sk-abcdefghijklmnopqrstuvwxyz0123"
    )
    document["checksum"] = checksum(document["body"])  # re-seal: a valid, secret-bearing file
    path.write_text(json.dumps(document), encoding="utf-8")
    assert main(["scrub", str(path)]) == 0
    assert "sk-abcdefghijklmnopqrstuvwxyz0123" not in path.read_text(encoding="utf-8")
    assert main(["verify", str(path)]) == 0  # scrub re-seals the checksum


def test_scrub_refuses_to_launder_a_tampered_cassette(tmp_path: Path, capsys):
    """F-04: scrub must not convert detected tampering into a valid cassette.

    Rewriting a file whose checksum no longer matches its body would launder the
    mismatch into an apparently sound cassette. The original bytes must survive.
    """
    path = make_cassette(tmp_path)
    document = json.loads(path.read_text(encoding="utf-8"))
    document["body"]["interactions"][0]["response"]["body"]["output"][0]["content"][0]["text"] = (
        "tampered sk-abcdefghijklmnopqrstuvwxyz0123"
    )
    path.write_text(json.dumps(document), encoding="utf-8")  # checksum now stale
    tampered = path.read_bytes()

    assert main(["scrub", str(path)]) != 0
    assert path.read_bytes() == tampered, "a refused scrub must not modify the file"
    assert "launder" in capsys.readouterr().err


def test_scrub_check_does_not_write(tmp_path: Path):
    path = make_cassette(tmp_path)
    before = path.read_text(encoding="utf-8")
    assert main(["scrub", str(path), "--check"]) == 0
    assert path.read_text(encoding="utf-8") == before


def test_missing_file_is_a_clean_error(tmp_path: Path, capsys):
    """A typo in a filename must fail, not silently inspect nothing.

    This previously asserted exit 0 and "interactions: 0" -- encoding the bug:
    a CI step meant to check a cassette passed while checking no cassette at all.
    """
    assert main(["inspect", str(tmp_path / "nope.tape.json")]) == 1
    captured = capsys.readouterr()
    assert "does not exist" in captured.err
    assert "Traceback" not in captured.err
    assert "interactions: 0" not in captured.out


def test_corrupt_file_fails(tmp_path: Path, capsys):
    path = tmp_path / "bad.tape.json"
    path.write_text("{", encoding="utf-8")
    assert main(["inspect", str(path)]) == 1
    assert "error" in capsys.readouterr().err


def test_usage_error_without_command():
    with pytest.raises(SystemExit) as excinfo:
        main([])
    assert excinfo.value.code == 2


def test_the_cli_is_runnable_as_a_module():
    """`python -m tapewright.cli` must work, not just the console script.

    A `__main__` guard placed anywhere but the end of the module leaves later
    functions undefined at import time — which is exactly what happened once.
    """
    import subprocess
    import sys

    completed = subprocess.run(
        [sys.executable, "-m", "tapewright.cli", "--version"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    assert "tapewright " in completed.stdout


def test_every_subcommand_handler_exists_when_the_parser_is_built():
    """Building the parser must not reference an undefined handler.

    This catches a `__main__` block or any code inserted above a handler
    definition, which only shows up when that subcommand is actually invoked.
    """
    from tapewright import cli

    parser = cli.main.__globals__["_build_parser"]()
    names = []
    for action in parser._actions:
        if action.__class__.__name__ == "_SubParsersAction":
            names = list(action.choices)
            for sub in action.choices.values():
                handler = sub.get_default("handler")
                assert callable(handler), f"subcommand {sub.prog} has no callable handler"
    assert {"verify", "lint", "inspect", "tools", "diff", "sign"} <= set(names)


def test_scrub_reports_what_it_found_then_leaves_nothing(tmp_path, capsys):
    """`0 findings` after a scrub is only reassuring if we saw the before."""
    import json as jsonlib

    from tapewright.core import checksum

    req = {"path": "/responses", "body": {"input": "mail ada@example.com"}}
    body = {
        "meta": {},
        "interactions": [
            {
                "cache_key": "k" * 64,
                "request": req,
                "response": {"status": 200, "body": {"text": "ghp_" + "a" * 36}},
            }
        ],
    }
    path = tmp_path / "leaky.tape.json"
    path.write_text(
        jsonlib.dumps(
            {
                "format": "tapewright.cassette",
                "schema_version": 2,
                "checksum": checksum(body),
                "body": body,
            }
        ),
        encoding="utf-8",
    )

    code = cli.main(["scrub", str(path)])
    out = capsys.readouterr().out
    assert code == 0
    assert "2 finding(s)" in out
    # The report must not echo the secret into the CI log.
    assert "ada@example.com" not in out

    text = path.read_text(encoding="utf-8")
    assert "ada@example.com" not in text
    assert "ghp_" + "a" * 36 not in text

    code = cli.main(["scrub", "--check", str(path)])
    assert code == 0
    assert "already clean" in capsys.readouterr().out
