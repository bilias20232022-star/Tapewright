# Examples

Four ways to see `tapewright` work, in increasing order of realism.

## 0. No key, no live calls: the simulated demo

```bash
python examples/03_offline_demo.py
```

Records a cassette using a **scripted** transport (the model strings come from the
script, not from Grok — the cassette's provenance says so), then replays it with
`tapewright.blocked` armed, so any attempt by Tapewright's own transport to reach
the network fails. `blocked` guards Tapewright's transport; it is not a
process-wide network sandbox. This is the "does the loop work" demo.

## 1. One real run against Grok

```bash
export XAI_API_KEY=xai-...
python examples/01_record_fix.py
```

Runs the two-stage agent against `fixture-repo/`, which contains a deliberately
broken `charge_endpoint` and a failing test. Grok plans the repair, writes a diff,
`tapewright` validates and applies it, and the fixture's test suite goes green.
Every model call is written to `examples/.tapewright/fix-expired-card.tape.json`.

Cost: two model calls, a few thousand input tokens.

## 2. Replay it forever

```bash
python examples/02_replay_fix.py
```

No key, no live calls, no cost. Prints the recorded plan and the recorded interactions.

## 3. A committed regression test for an agent run

```bash
python examples/recipe/record.py     # once, with a key
pytest examples/recipe -q            # offline from then on
```

[`recipe/test_expired_card.py`](recipe/test_expired_card.py) is the pattern to copy
into a real project. It asserts the *contract* of the run — two model calls, the
diff touches only the HTTP error boundary, the diff applies cleanly to the pristine
fixture, two runs are byte-identical, and a changed prompt raises `CacheMissError`.

## The fixture repo

`fixture-repo/` is a dependency-free toy checkout service. Its bug is real and
small: `charge_endpoint` lets `ExpiredCard` escape as a 500 instead of returning a
402. `pytest tests` inside it fails on a fresh checkout — that failing test is the
problem statement the agent is given.

```bash
cd examples/fixture-repo && PYTHONPATH=. pytest tests -q    # 1 failed, 1 passed
```

## Notes

- The cassette in `recipe/.tapewright/` that ships with the repository was produced
  with a scripted transport and is labelled as such in its metadata. Running
  `record.py` replaces it with a genuine recording.
- `examples/.tapewright/` is in `.gitignore` except for the sample cassettes;
  local recordings stay out of the way.
