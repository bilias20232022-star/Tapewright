# Behavioural diffs: did the agent change, or did the JSON?

`tapewright diff before.tape.json after.tape.json` answers one question:

> I edited the prompt / the tool / the model. **Did the agent behave
> differently?**

Not "did the file change" — it always changes. Every recording carries new
response ids, new timestamps, a new checksum. Comparing raw JSON gives a wall of
noise with the one meaningful line hidden in it.

```
$ tapewright diff before.tape.json after.tape.json
[model step 2] model text changed
      before: Refunded 12.00 to the customer.
      after:  Refunded 12.50 to the customer.
[tool step 1] arguments for 'refund' changed
      before: {'amount': 12.0}
      after:  {'amount': 12.5}
[tool step 1] result of 'refund' changed
      before: {'refunded': 12.0}
      after:  {'refunded': 12.5}

4 change(s): 2 model, 2 tool
```

You can see the *cause* (the argument doubled in precision) and the *effect*
(the sentence) in the same output, in causal order.

## What is compared

| Kind | What it means |
| --- | --- |
| `tool` | A tool call's arguments or result changed |
| `model` | The model's text, or a request field, changed |
| `sequence` | A step was added, removed, or reordered |
| `meta` | A non-volatile metadata field changed |

Two deliberate rules:

- **Model text is compared exactly.** A reworded answer is a behaviour change.
  Don't want that? That's a different assertion — see `Flag`.
- **Tool arguments are compared structurally.** `{"a": 1, "b": 2}` equals
  `{"b": 2, "a": 1}`. Key order is not behaviour.

## What is ignored

These differ on every run and are stripped before comparison:

```
created_at, updated_at, tapewright_version, updated_by, schema_version, checksum
```

Add your own with `ignore=`:

```python
from tapewright import compare

result = compare(
    before.interactions,
    after.interactions,
    left_tools=before.tool_calls,
    right_tools=after.tool_calls,
    ignore={"request_id", "session_id"},
)
```

## The rule the tool will not break

**The diff reports; the human judges.** It never says "improved" or "broken" or
"regression". A shorter answer, a different tool, an extra step — the tool has no
idea which of those is better for your product, and pretending otherwise would
train people to trust a green checkmark that means nothing.

That is also why `diff` exits non-zero only when there *are* changes, not when
changes are "bad":

- `0` — no behavioural changes
- `1` — changes found (review them)
- `2` — could not compare (missing file, bad cassette)

In CI, use `0` vs `1` to decide whether a human needs to look, not to decide
whether the change was correct.

## When to reach for a diff

- **Prompt edits.** Did the reword change the tool call, or only the prose?
- **Model upgrades.** Did `grok-4.7` → the next model keep the same call
  sequence, or take a new path?
- **Refactors.** The agent's code changed; its behaviour should not have.
  An empty diff is the proof you want in the PR.
- **Incident review.** Compare the recording from before the incident with the
  one after.

## What it is not

It is not a *judge*. It will happily show you a change that is an improvement,
and it will not notice that a new answer is wrong if it is also different. For
"is this answer good?", use `tapewright.test` assertions and read them, or a
model-based judge outside this tool. The diff tells you *what moved*; deciding
whether it moved the right way is the part that needs you.

Related: [tool-replay.md](tool-replay.md) for what a replayed agent is allowed to
do, and [security.md](security.md) for why comparing two cassettes is not the
same as trusting either one.
