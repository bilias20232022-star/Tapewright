"""End-to-end demo with NO credentials and NO live calls.

    python examples/03_offline_demo.py

This script runs the full repair agent against the fixture repo twice:

1. **Simulated record** — a deterministic stand-in transport answers the two
   model calls, so tapewright can record a cassette without an API key.
   This is clearly a simulation: the strings come from this file, not from Grok.
2. **Replay** — the recorded cassette is replayed with ``tapewright.blocked``
   armed, proving the replay path never reaches Tapewright's HTTP transport.
   ``blocked`` is a transport-level guard, not a process-wide network sandbox.

Recording your own real cassette is one command:
``python examples/01_record_fix.py`` (needs ``XAI_API_KEY``).
"""

from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import shared

import tapewright
from tapewright.transport import FakeTransport, Response

HERE = Path(__file__).resolve().parent
FIXTURE = shared.FIXTURE
CASSETTE = "demo-simulated"

PROBLEM = shared.PROBLEM

# --- simulated model output (this file wrote it; Grok did not) ---------------
SIM_PLAN = {
    "summary": "Map ExpiredCard to HTTP 402 at the API boundary instead of letting it become a 500.",
    "steps": [
        {"file": "app/api.py", "intent": "Return 402 with an 'expired' error message."},
        {"file": "tests/test_checkout.py", "intent": "Confirm the expectation already covered."},
    ],
    "risk": "low",
}

SIM_PATCH = """--- a/app/api.py
+++ b/app/api.py
@@ -9,10 +9,10 @@
 def charge_endpoint(card: Card, amount_cents: int, order_id: str) -> tuple[int, dict]:
     try:
         result = charge(card, amount_cents, order_id)
     except ExpiredCard:
-        return 500, {"error": "internal server error"}  # BUG: should be 402
+        return 402, {"error": f"card {card.last4} is expired"}
     except DuplicateCharge as exc:
         return 409, {"error": f"duplicate charge for {exc}"}
     except ChargeError as exc:
         return 400, {"error": str(exc)}
     return 200, {"reference": result.reference, "amount_cents": result.amount_cents}
"""


def _message(text: str) -> dict:
    return {
        "id": "sim_resp",
        "object": "response",
        "model": "simulated-grok",
        "status": "completed",
        "output": [
            {
                "type": "message",
                "id": "sim_msg",
                "role": "assistant",
                "content": [{"type": "output_text", "text": text, "annotations": []}],
            }
        ],
    }


def scripted_response(body: dict) -> Response:
    """Answer like the two-stage agent: structured plan call, free-form patch call."""
    structured = "text" in body
    return Response(200, _message(json.dumps(SIM_PLAN) if structured else SIM_PATCH), {})


def simulated_transport() -> FakeTransport:
    """A scripted, stateless stand-in for the Grok API (see scripted_response)."""
    return FakeTransport({"/responses": lambda body: scripted_response(body)})


FILES = shared.FILES


def repo_context() -> dict[str, str]:
    """The exact bytes the agent sees: identical on both runs, by construction."""
    return {name: (FIXTURE / name).read_text(encoding="utf-8") for name in FILES}


def record(repo: Path, cassette_dir: Path) -> Path:
    # A replay key is required because this client presents a credential: the
    # cassette's keys are then derived from an HMAC over the unredacted request,
    # so two API keys cannot share a response. Without one, recording a
    # credential-bearing call is refused outright (that refusal is the point).
    os.environ.setdefault("TAPEWRIGHT_REPLAY_KEY", "offline-demo-replay-key-0123456789")
    client = tapewright.grok.wrap(
        CASSETTE,
        dir=cassette_dir,
        mode="record",
        model="simulated-grok",
        transport=simulated_transport(),
        api_key="simulated",
        cwd=repo,
    )
    # Call the agent the way an application does: one entry point.
    result = client.fix(PROBLEM, context=repo_context(), apply=False)
    print("1. simulated record")
    print(f"   plan:  {result.plan.summary}")
    print(f"   patch: {result.summary()} (validated against the fixture, not applied)")
    path = client.tape.commit()
    assert path is not None
    print(f"   cassette: {path}")
    return path


def replay(repo: Path, cassette_dir: Path) -> None:
    print("\n2. replay (Tapewright transport guarded with tapewright.blocked)")

    # Replay must ask the *same* question as the recording: the demo's scratch
    # copy already carries the patch, so re-reading the files would change the
    # prompt. The context is frozen below to what the recording saw.
    frozen_context = repo_context()

    @tapewright.blocked
    def run() -> str:
        client = tapewright.grok.wrap(
            CASSETTE,
            dir=cassette_dir,
            mode="replay",
            model="simulated-grok",  # must match the recording: the model is part of the key
            # The same credential identity the recording used. Under a replay key
            # the cache key is derived from the credential, so replaying with a
            # different one is a cache miss by design.
            api_key="simulated",
            cwd=repo,
        )
        return client.fix(PROBLEM, context=frozen_context).plan.summary

    summary = run()
    print(f"   replay plan: {summary}")

    snapshots = tapewright.load_snapshots(cassette_dir / f"{CASSETTE}.tape.json")
    print(f"   interactions replayed: {snapshots.count}")
    print("   no live calls, no API key, no cost")


if __name__ == "__main__":
    # Work on scratch copies so the demo is idempotent and never rewrites the
    # committed sample cassette in the source tree.
    workdir = Path(tempfile.mkdtemp(prefix="tapewright-demo-")) / "repo"
    shutil.copytree(FIXTURE, workdir)
    cassette_dir = Path(tempfile.mkdtemp(prefix="tapewright-demo-cassettes-"))
    print(f"scratch copy of the fixture repo: {workdir}\n")
    record(workdir, cassette_dir)
    replay(workdir, cassette_dir)
    print("\nNext: TAPEWRIGHT_MODE=record XAI_API_KEY=... python examples/01_record_fix.py")
