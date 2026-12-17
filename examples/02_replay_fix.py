"""Replay the recorded repair offline: no API key, no live calls, no cost.

    python examples/02_replay_fix.py

Arms ``tapewright.blocked`` first, so any attempt by Tapewright's transport to
reach the network fails the script instead of quietly spending tokens.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import shared  # noqa: E402

import tapewright  # noqa: E402
from tapewright.core import response_text  # noqa: E402

HERE = Path(__file__).resolve().parent
CASSETTE = "fix-expired-card"
PATH = HERE / ".tapewright" / f"{CASSETTE}.tape.json"

# Must match examples/01_record_fix.py byte for byte: the prompt is part of the
# recording's fingerprint, which is what makes drift detectable.
PROBLEM = shared.PROBLEM

FILES = shared.FILES


def main() -> int:
    if not PATH.exists():
        print(f"no cassette at {PATH.relative_to(ROOT)}")
        print("run `python examples/01_record_fix.py` once (needs XAI_API_KEY)")
        return 1

    @tapewright.blocked
    def replay() -> tapewright.grok.FixResult:
        client = tapewright.grok.wrap(CASSETTE, dir=HERE / ".tapewright", mode="replay")
        context = shared.context()
        return client.fix(PROBLEM, context=context)

    result = replay()
    print(f"plan:  {result.plan.summary}")
    print(f"patch: {result.summary()}")

    snapshots = tapewright.load_snapshots(PATH)
    print(f"\nrecorded interactions: {snapshots.count}")
    for index, request in enumerate(snapshots.requests):
        body = request.get("body") or {}
        kind = "structured plan call" if "text" in body else "free-form patch call"
        print(f"  [{index}] {body.get('model')}  {kind}")
    for index, response in enumerate(snapshots.responses):
        print(f"  [{index}] -> {response_text(response).splitlines()[0][:90]}")
    print("\nreplayed offline; no credentials, no live calls, no cost")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
