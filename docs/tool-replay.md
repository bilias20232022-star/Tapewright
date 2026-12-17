# Tool replay: why model replay is not enough

## The defect this fixes

Recording Grok's HTTP responses makes the *model* reproducible. It does nothing
for the tools an agent calls. Replayed naively, this happens:

```python
def send_email(to, body):
    smtp.send(to, body)  # <- real side effect
    return {"status": "sent"}


agent.tool_call("notify the customer", {"send_email": send_email}, ...)
```

Run once with `TAPEWRIGHT_MODE=record`: the email is sent, the transcript is
saved. Run the test suite with `TAPEWRIGHT_MODE=replay`: **the email is sent
again** — once per developer, once per CI job, forever, for free. The recorded
model response is faithfully replayed, and the tool fires anyway.

This was a real bug in tapewright 0.1.0, demonstrated in
`tests/test_tools.py::test_replay_does_not_re_execute_a_side_effecting_tool`
before the fix.

## The distinction that matters

| Layer | What is recorded | What replay returns |
| --- | --- | --- |
| Model | HTTP request/response pairs | The recorded response body |
| Tool | Name, arguments, result, ok/error, timing | The recorded result |

These are separate ledgers in the cassette (`body.interactions` and
`body.tool_calls`) because an agent can call two tools in one model turn and zero
models between two tool calls. Interleaving them into one list would make
positional replay ambiguous.

## Guarantees, precisely

In `replay` and `once` modes the ledger answers every tool call and **the tool
body is never invoked**. That is a property of the code path, not a convention:

```python
def call(self, name, arguments, body, *, extra_key=()):
    ...
    if self.mode in LIVE_MODES:
        return self._execute(...)  # body() is called here, only here
    entry = self._next_entry(...)  # replay: body is not referenced
```

What that buys you:

- **No repeated side effects** from recorded tools: no second email, charge,
  file write, API call, or database row.
- **Strict matching.** The *n*-th tool call must match the *n*-th recorded call.
  A different tool or different arguments raises `ToolReplayError` naming both,
  rather than returning a plausible-looking wrong answer.
- **Failure replay.** A tool that raised during recording raises
  `RecordedToolError` on replay, with the original type in
  `.original_type`, so an agent's error path stays testable.
- **Sealed ledgers.** `client.seal()` freezes the call set; a new tool path during
  replay fails instead of consuming a step.

## What is *not* guaranteed

This is a record/replay boundary, not a sandbox. In live modes the tool body runs
exactly as it would without tapewright. Specifically:

- **Tools must go through `grok.tool_call()`.** A side effect performed directly
  by your application code — outside the tool loop — is invisible to the ledger
  and will happen during replay. The ledger records the calls the *agent*
  makes.
- **Unrecorded tools are refused, not executed.** That is the safe failure, but
  it means a genuinely new code path needs a re-record.
- **Cassettes survive redaction, not classification.** If a tool's arguments carry
  a secret in a shape the redactor does not recognise, it is written to disk. See
  [security.md](security.md).
- **A replayed tool result is data, not an object.** A tool returning a database
  connection handle cannot be replayed; the ledger stores an `OpaqueResult`
  sentinel and warns. Tools that return JSON-shaped data replay exactly.

## Result projection

Tool results are projected to JSON-safe data on write:

| Input | Recorded as |
| --- | --- |
| `bool`, `int`, `float`, `str`, `None` | itself |
| `dict`, `list`, `tuple` | recursively projected (`tuple` → list) |
| `set`, `frozenset` | sorted list |
| `dataclasses` instance | expanded to a dict of its fields |
| pydantic-style `.model_dump()` | the dumped value |
| `datetime`, `date`, `time` | ISO-8601 string |
| `Decimal`, `UUID`, `Path` | string |
| `Enum` | its value |
| `bytes` | `{"$type": "bytes", "len": n}` (opaque, warned) |
| anything else | `{"$type": "...", "repr": "..."}` (opaque, warned) |

Replaying an opaque value returns an `OpaqueResult` string that begins
`<unreplayable ...>`, so it fails loudly rather than silently producing garbage.
Pass `project=` to `tool_call()` to control this for your own types.

## Auditing a recording

```bash
tapewright tools tapes/refund.tape.json          # list calls, show findings
tapewright tools tapes/refund.tape.json --strict # exit 1 on any finding
```

`tools.audit()` reports conservative heuristics — opaque results, a tool appearing
twice (order matters for positional replay), a failure with no recorded class, a
missing duration. They say *look here*; they do not decide whether a tool was safe
to replay, because that cannot be known from its name.

## Asserting on tool behaviour

```python
from tapewright import Flag, test


@test(
    cassette="refund",
    check=[
        Flag("checked the order before refunding", lambda t: t.calls("lookup_order") == 1),
        Flag("never refunded more than once", lambda t: t.calls("refund") <= 1),
        Flag(
            "used the right order id",
            lambda t: t.tool_args("lookup_order")[0]["order_id"] == "4821",
        ),
    ],
)
def test_refund_agent(): ...
```

`Snapshots` reads both ledgers, so `t.calls(...)` covers tool invocations whether
they were replayed or recorded in this session.

## Mode changes, concurrency, and timeouts

`Tapewright.set_mode` is linearisable against tool execution, and the guarantees
are enforced by the ledger's admission control rather than by convention.

- **New calls are refused while a transition is pending.** A call issued
  concurrently with a mode change cannot be given a consistent record/replay
  guarantee, so it raises `TapewrightError` naming the cause instead of guessing.
  (A call that arrives *while* the transition holds the lock simply waits, then
  runs under the new mode.)
- **A transition does not return while a live tool body is still running.**
  `set_mode()` returning therefore means no live execution remains. A tool
  admitted *before* the transition completes as a live call; aborting user code
  mid-flight is not something a record/replay library may do.
- **`transition_timeout` (default 30s) bounds every wait a transition performs,
  including the lock acquisition itself.** It raises `LedgerTransitionTimeout`
  rather than proceeding, because proceeding is the race the transition exists to
  close. This matters in practice: before Phase 4.11 the lock acquisition was
  unbounded, so on re-entrant paths the timeout was never reached and the call
  hung forever.

### Re-entrancy is rejected, not tolerated

A transition, a tool call, or a mode-provider callback that re-enters the ledger
on the thread already inside a transition raises `ReentrantTransitionError`
immediately. This covers:

| Attempt | Result |
| --- | --- |
| `begin_transition()` nested inside `begin_transition()` | `ReentrantTransitionError` |
| `ledger.call()` inside a `begin_transition()` block | `ReentrantTransitionError` |
| `tape.set_mode()` inside a `begin_transition()` block | `ReentrantTransitionError` |
| `set_mode()` from inside a tool body | `LedgerTransitionTimeout` (the body holds a live lease) |
| a `mode_provider` that transitions while `call()` reads the mode | **works** — the provider runs outside the lock |

The last row is not a special case bolted on: no caller-supplied callback
(`mode_provider`, `epoch_provider`, the redaction function, the projection
function, or the tool body) ever executes while the admission lock is held, so a
callback that touches the ledger cannot deadlock the call that invoked it.

`ReentrantTransitionError` is a `TapewrightError`, so existing handlers keep
working, and it says what a timeout cannot: waiting again would never help.

### What is *not* guaranteed

- Mode changes are not serialisable against arbitrary user code outside a tool
  body. If your code switches modes from a background thread while another thread
  is mid-`call`, the concurrent call is refused (or waits) — it is never given a
  torn view.
- `transition_timeout` bounds *waiting*. A tool body that never returns will
  still make `set_mode` time out and raise; the body itself is not interrupted.
