#!/usr/bin/env python3
"""The defining demonstration: replay an agent without repeating its side effect.

Runs one agent with a tool that has a real, observable external effect — it
writes a row to a fake "outbox" on disk. Then replays the same agent with
Tapewright's transport guarded by ``tapewright.blocked`` and the tool body
armed to explode if it is called.

If tapewright is doing its job, the outbox ends with exactly one row: the one
written while recording. A naive record/replay tool ends with two.

    python examples/04_side_effect_demo.py

No API key, no live calls. The model transport is scripted so the demonstration is
deterministic and free, and the script says so rather than implying a live run.
"""

from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import tapewright  # noqa: E402
from tapewright import Config  # noqa: E402
from tapewright.grok import GrokClient  # noqa: E402
from tapewright.transport import FakeTransport, Response  # noqa: E402

MODEL = "simulated-grok"

SUPPORT_TOOL = {
    "type": "function",
    "name": "open_ticket",
    "description": "Open a support ticket for a customer",
    "parameters": {
        "type": "object",
        "properties": {
            "customer": {"type": "string"},
            "subject": {"type": "string"},
            "amount": {"type": "number"},
        },
        "required": ["customer", "subject", "amount"],
    },
    "strict": True,
}


def model_says_open_ticket() -> dict:
    return {
        "id": "resp_plan",
        "output": [
            {
                "type": "function_call",
                "name": "open_ticket",
                "call_id": "call_ticket_1",
                "arguments": json.dumps(
                    {"customer": "cust-1042", "subject": "Duplicate charge", "amount": 42.5}
                ),
            }
        ],
    }


def model_says_done() -> dict:
    return {
        "id": "resp_done",
        "output": [
            {
                "type": "message",
                "role": "assistant",
                "content": [
                    {
                        "type": "output_text",
                        "text": (
                            "Opened ticket #1001 for cust-1042 about a duplicate "
                            "charge of 42.50 and told them to expect a reply within a day."
                        ),
                    }
                ],
            }
        ],
    }


def scripted_transport() -> FakeTransport:
    """Stand in for api.x.ai so this demo costs nothing and never flakes."""
    return FakeTransport(
        {
            "/responses": [
                Response(200, model_says_open_ticket(), {}),
                Response(200, model_says_done(), {}),
            ]
        }
    )


def main() -> int:
    workdir = Path(tempfile.mkdtemp(prefix="tapewright-demo-"))
    tapes = workdir / "tapes"
    outbox = workdir / "outbox.jsonl"

    def open_ticket(customer: str, subject: str, amount: float) -> dict:
        """A tool with a REAL, observable external effect."""
        ticket = {"id": 1001, "customer": customer, "subject": subject, "amount": amount}
        with outbox.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(ticket) + "\n")
        return {"ticket_id": 1001, "status": "open", "customer": customer, "amount": amount}

    def outbox_rows() -> list[dict]:
        if not outbox.exists():
            return []
        return [json.loads(line) for line in outbox.read_text(encoding="utf-8").splitlines()]

    prompt = (
        "Customer cust-1042 reports a duplicate charge of 42.50. "
        "Open a support ticket and reply to them."
    )

    line = "=" * 78
    print(line)
    print("TAPEWRIGHT: replaying an agent must not repeat its side effects")
    print(line)
    print()
    print("The tool 'open_ticket' appends a row to a real file on disk.")
    print("The model is scripted, so this run is free and deterministic.")
    print()

    # -- 1. RECORD ---------------------------------------------------------
    print("[1/4] Recording the agent against a scripted model transport…")
    # A replay key is required because this client presents a credential: the
    # cassette's keys are then derived from an HMAC over the unredacted request,
    # so two API keys cannot share a response. Without one, recording a
    # credential-bearing call is refused outright (that refusal is the point).
    os.environ.setdefault("TAPEWRIGHT_REPLAY_KEY", "side-effect-demo-replay-key-0123456789")
    recorder = GrokClient(
        api_key="simulated",
        model=MODEL,
        config=Config(dir=tapes, mode="record"),
        transport=scripted_transport(),
    )
    recorder.tape.provenance = {"api": "scripted", "model": MODEL, "note": "demo run"}
    recorded_answer = recorder.tool_call(
        prompt, {"open_ticket": open_ticket}, declarations=[SUPPORT_TOOL]
    )
    recorder.tape.commit(provenance={"api": "scripted", "model": MODEL, "style": "responses"})
    rows_after_record = outbox_rows()
    print(f"      agent answered: {recorded_answer[:64]}…")
    print(f"      outbox rows: {len(rows_after_record)}")
    print()

    # -- 2. ARM THE TRAP ---------------------------------------------------
    print("[2/4] Re-arming the tool so any real call raises loudly…")

    def open_ticket_if_called(**kwargs):
        raise AssertionError(
            "the tool was executed during replay — a real ticket would have been created"
        )

    trap_calls: list[dict] = []

    def watched_open_ticket(**kwargs):
        trap_calls.append(kwargs)
        return open_ticket_if_called(**kwargs)

    # -- 3. REPLAY ---------------------------------------------------------
    print("[3/4] Replaying with Tapewright's transport blocked and no API key…")
    with tapewright.blocked():
        player = GrokClient(
            # The same credential identity the recording used. Under a replay key
            # the cache key is derived from the credential, so replaying with a
            # different one is a cache miss by design -- that separation is what
            # stops one tenant being served another's answer. No network call is
            # made: the transport below raises if anything is sent.
            api_key="simulated",
            model=MODEL,
            config=Config(dir=tapes, mode="replay"),
            transport=FakeTransport({}),  # any network use would fail here
        )
        replayed_answer = player.tool_call(
            prompt, {"open_ticket": watched_open_ticket}, declarations=[SUPPORT_TOOL]
        )
    rows_after_replay = outbox_rows()
    print(f"      agent answered: {replayed_answer[:64]}…")
    print(f"      outbox rows: {len(rows_after_replay)}")
    print()

    # -- 4. PROVE IT -------------------------------------------------------
    print("[4/4] Checking the claims…")
    ledger = player.tape.ledger()
    report = ledger.report
    checks = [
        ("the model response was reproduced exactly", replayed_answer == recorded_answer),
        ("replay executed zero tool bodies", not trap_calls),
        ("the outbox still has exactly one row", len(rows_after_replay) == 1),
        ("that row is the recorded ticket", rows_after_replay[0]["customer"] == "cust-1042"),
        ("the ledger served the call from the cassette", report.replayed == 1),
        ("nothing was executed live", report.executed == 0),
    ]
    for description, ok in checks:
        print(f"      {'PASS' if ok else 'FAIL'}  {description}")
    print()
    print(f"      ledger report: {report.summary()}")
    print()

    if all(ok for _, ok in checks):
        print("Result: the agent replayed identically and the world was touched once.")
        print()
        print("A model-response cache would have printed the same answer and created")
        print("a second ticket. The difference is the tool ledger.")
        code = 0
    else:
        print("Result: FAILED - one of the guarantees above did not hold.")
        code = 1

    print()
    print(f"Cassette: {tapes / 'default.tape.json'}")
    shutil.rmtree(workdir, ignore_errors=True)
    return code


if __name__ == "__main__":
    # A Windows console defaults to cp1252, which cannot encode every char this
    # script prints. Reconfigure rather than lose the run to an encoding error.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if not (ROOT / "src" / "tapewright").is_dir():
        print("run this from a source checkout", file=sys.stderr)
        raise SystemExit(2)
    raise SystemExit(main())
