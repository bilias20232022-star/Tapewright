"""Record the `expired-card` cassette used by test_expired_card.py.

    export XAI_API_KEY=xai-...
    python examples/recipe/record.py

Runs the real two-stage agent once against the fixture repo and writes
``examples/recipe/.tapewright/expired-card.tape.json``. Commit that file: it is
the artifact that makes the recipe offline, deterministic and free forever.
"""

from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "src"))
sys.path.insert(0, str(HERE))

from test_expired_card import CASSETTE, FIXTURE, PROBLEM, TAPES, context  # noqa: E402

import tapewright  # noqa: E402


def main() -> int:
    for stale in TAPES.glob(f"{CASSETTE}*.tape.json"):
        stale.unlink()
    client = tapewright.grok.wrap(CASSETTE, dir=TAPES, mode="record", cwd=FIXTURE)
    result = client.fix(PROBLEM, context=context(), apply=False)
    path = client.tape.commit()
    print(f"plan:  {result.plan.summary}")
    print(f"patch: {result.summary()}")
    print(f"cassette: {path}")
    print(f"model:  {client.model}   (replay will fingerprint this exact value)")
    return 0 if not result.empty else 1


if __name__ == "__main__":
    raise SystemExit(main())
