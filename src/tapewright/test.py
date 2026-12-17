"""The decorator that turns a pytest-style function into a replayed contract test.

Two ways to run an agent test:

1. **Inline recording** (what the Grok workflow examples use). Wrap the agent in
   :func:`tapewright.grok.wrap`; the decorator records on the first run and
   replays on every later run, automatically. Best for interactive work.

2. **Explicit cassette** (what CI uses). ``@tapewright.test(cassette="refund")``
   against a cassette committed to the repo. Deterministic, offline, free.

In both cases the recorded call graph is available to assertions, so a test can
check *how* the agent reasoned — which tools it called, with which arguments,
and in which order — not just its final string.
"""

from __future__ import annotations

import functools
import inspect
import os
from collections.abc import Callable, Iterable
from typing import Any

from .config import Config
from .core import Flag, Snapshots, Tapewright
from .errors import TapewrightError, TestFailure

_ADDED_TO_PYTEST: set[int] = set()


def fail(condition: bool, message: str) -> None:
    """Raise :class:`TestFailure` when ``condition`` is falsy.

    Thin sugar over ``assert`` that survives ``python -O`` (which strips
    assertions) and is available even when the decorated function's own name is
    shadowed by importing ``tapewright.test``.
    """
    if not condition:
        raise TestFailure(message)


def _info(message: str) -> None:
    """Progress notice. Never fails a test."""
    print(message)


def _emit(message: str) -> None:
    """Fail the current test. Portable across pytest, unittest, and scripts."""
    raise TestFailure(message)


def test(
    fn: Callable[..., Any] | None = None,
    *,
    cassette: str | None = None,
    check: Iterable[Flag] | Flag | None = None,
    add: bool = False,
    name: str | None = None,
    config: Config | None = None,
    tape: Tapewright | None = None,
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Decorator. See module docstring for the two execution modes.

    Args:
        cassette: Cassette name (no extension). Defaults to the function name.
        check: One flag or an iterable of flags evaluated after replay.
        add: Register the decorated function with pytest without renaming it.
        name: Human-readable test name shown in failure output.
    """
    flags: tuple[Flag, ...] = ()
    if check is None:
        flags = ()
    elif isinstance(check, Flag):
        flags = (check,)
    else:
        flags = tuple(check)

    def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            test_name = name or func.__name__
            local_tape = tape
            if local_tape is None:
                cfg = config or Config.from_env()
                local_tape = Tapewright(cassette or func.__name__, config=cfg)
            _install_tape(local_tape)

            mode = local_tape.mode
            try:
                result = func(*args, **kwargs)
            except Exception:
                _finalize(local_tape)
                raise

            if mode in {"record", "once"}:
                path = local_tape.commit()
                if path is not None:
                    _info(f"tapewright: recorded {local_tape.total} step(s) -> {path}")

            # Evaluate every flag, then report: the first failure should not hide
            # the state of the others.
            snapshots = local_tape.snapshots()
            failures: list[str] = []
            warnings: list[str] = []
            for flag in flags:
                passed, detail = flag.evaluate(snapshots)
                if passed:
                    continue
                message = f"{flag.description}{(': ' + detail) if detail else ''}"
                (failures if flag.severity == "error" else warnings).append(message)

            _finalize(local_tape)
            if failures:
                _emit(f"FAILED {test_name}: " + "; ".join(failures))
            for warning in warnings:
                _info(f"tapewright: WARNING {test_name}: {warning}")
            return result

        if add and inspect.isfunction(func):
            _register_with_pytest(wrapper)
        return wrapper

    if fn is not None and callable(fn) and not isinstance(fn, Flag):
        return decorator(fn)
    return decorator


def _register_with_pytest(wrapper: Callable[..., Any]) -> None:
    """Add the function to the calling module as ``test_<name>`` for pytest.

    Lets users keep a short decorator name (``@tapewright.test``) while pytest
    still discovers ``test_<name>``.
    """
    if id(wrapper) in _ADDED_TO_PYTEST:
        return
    frame = inspect.currentframe()
    module_globals = (
        frame.f_back.f_back.f_globals if frame and frame.f_back and frame.f_back.f_back else None
    )
    if module_globals is not None:
        module_globals[f"test_{wrapper.__name__}"] = wrapper
        _ADDED_TO_PYTEST.add(id(wrapper))


def _install_tape(tape: Tapewright) -> None:
    """Point the default Grok client at this test's cassette.

    Keeps one ergonomic default: a test body just calls ``grok.fix(...)`` and the
    correct cassette is used, without threading a client through every call.
    """
    from . import grok as grok_mod

    existing = grok_mod._default_client
    if existing is not None and existing.tape is tape:
        return
    # The fingerprint covers the model, the endpoint and the request shape, so
    # a client rebuilt for a different style or base URL computes keys the
    # cassette never stored and replay dies with CacheMissError. The cassette
    # records all three in ``meta.provenance``; restore what the default client
    # was configured with and let the recording supply the rest.
    api_style = getattr(existing, "api_style", None)
    base_url = getattr(existing, "base_url", None)
    server_side_state = getattr(existing, "server_side_state", None)
    # The cassette is authoritative: a default client left over from an earlier
    # test may carry the default style while this tape was recorded in chat.
    try:
        provenance = tape._open().meta.get("provenance") or {}
    except TapewrightError:
        provenance = {}
    if isinstance(provenance, dict):
        style = provenance.get("style")
        if style in {"responses", "chat"}:
            api_style = style
        state = provenance.get("state")
        if state in {"client", "previous_response_id"}:
            server_side_state = state
        endpoint = provenance.get("api")
        if isinstance(endpoint, str) and endpoint:
            base_url = endpoint
    options: dict[str, Any] = {
        # The API key and working directory must carry over. Phase 4.7 made the
        # credential part of request identity, so a client rebuilt without its
        # key produces a different cache key than the one it recorded with --
        # a replay through this decorator could never find its own cassette.
        "api_key": (existing._api_key if existing else None),
        "cwd": (existing.cwd if existing else None),
        "model": (existing.model if existing else None),
        "transport": (existing._transport if existing else None),
    }
    if api_style is not None:
        options["api_style"] = api_style
    if base_url is not None:
        options["base_url"] = base_url
    if server_side_state is not None:
        options["server_side_state"] = server_side_state
    grok_mod._default_client = grok_mod.GrokClient(tape=tape, **options)


def _finalize(tape: Tapewright) -> None:
    mode = tape.mode
    if mode == "replay":
        leftovers = tape.unmatched()
        if leftovers:
            _info(
                f"tapewright: {len(leftovers)} recorded interaction(s) were never replayed "
                f"from {tape.path.name}; the cassette may be stale"
            )


def load_snapshots(path: str | os.PathLike[str], *, verify: bool = True) -> Snapshots:
    """Inspect a cassette without running anything (useful in notebooks)."""
    from pathlib import Path

    from .core import Cassette

    return Snapshots(Cassette.load(Path(path), verify=verify).interactions)


__all__ = ["Flag", "fail", "load_snapshots", "test"]
