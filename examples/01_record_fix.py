"""Record a Grok repair session for the fixture repo (run once, with a key).

    export XAI_API_KEY=xai-...
    python examples/01_record_fix.py

What happens:
1. tapewright sends the repo context to Grok.
2. Grok plans the repair (schema-constrained JSON).
3. Grok writes a unified diff; tapewright validates and applies it.
4. The fixture's pytest suite goes green.
5. Every model call is written to ``examples/.tapewright/fix-expired-card.tape.json``.

That cassette is the artifact. ``03_offline_demo.py``, the recipe test, and your
own CI can replay it offline, deterministically and for free.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import shared  # noqa: E402

import tapewright  # noqa: E402

HERE = Path(__file__).resolve().parent
FIXTURE = shared.FIXTURE
CASSETTE = "fix-expired-card"

PROBLEM = shared.PROBLEM

FILES = shared.FILES


def repo_context() -> dict[str, str]:
    """The exact bytes the agent sees (shared with the replay script)."""
    return shared.context()


def run_pytest(repo: Path) -> tuple[int, str]:
    completed = subprocess.run(
        [sys.executable, "-m", "pytest", "tests", "-q"],
        cwd=repo,
        capture_output=True,
        text=True,
        env={"PYTHONPATH": str(repo), "PATH": "/usr/bin:/bin:/usr/local/bin"},
    )
    return completed.returncode, (completed.stdout + completed.stderr).strip()


def main() -> int:
    if not os.environ.get("XAI_API_KEY"):
        print("XAI_API_KEY is not set.")
        print(
            "  record a real cassette:  export XAI_API_KEY=xai-... && python examples/01_record_fix.py"
        )
        print("  or try the keyless demo: python examples/03_offline_demo.py")
        return 2

    for stale in (HERE / ".tapewright").glob(f"{CASSETTE}*.tape.json"):
        stale.unlink()

    # Work on a scratch copy so the checked-in fixture stays pristine (its failing
    # test is the whole premise of the example).
    workdir = Path(tempfile.mkdtemp(prefix="tapewright-record-")) / "repo"
    shutil.copytree(FIXTURE, workdir)

    code, before = run_pytest(workdir)
    print(f"before: pytest exit {code}\n{before.splitlines()[-1] if before else ''}\n")

    client = tapewright.grok.wrap(CASSETTE, dir=HERE / ".tapewright", mode="record", cwd=workdir)
    result = client.fix(PROBLEM, context=repo_context())

    print(f"plan:  {result.plan.summary} (risk: {result.plan.risk})")
    for path, intent in result.plan.steps:
        print(f"  - {path}: {intent}")
    print(f"patch: {result.summary()}")
    cassette = client.tape.commit()
    print(f"cassette: {cassette}  (model: {client.model})")

    if result.empty:
        print("\nthe model reported no change was needed; nothing to verify")
        return 1

    code, after = run_pytest(workdir)
    print(f"\nafter: pytest exit {code}")
    print(after[-1200:])
    if code != 0:
        print("\nsuite still failing — inspect this diff before committing it:\n")
        print(result.patch)
        return 1
    print("\nsuite is green. Commit the cassette to make this run reproducible.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
