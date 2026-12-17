"""Structural nesting limits for cassette data.

Phase 4.6 reproduced a raw ``RecursionError`` traceback from ``tapewright lint``
on a checksum-valid cassette with about 400 levels of nesting. The library walks
request trees recursively in several places (credential evidence, redaction,
scrubbing) and none of them bounded the depth, so a hostile or merely unusual
cassette took the process down with an uncaught ``RecursionError`` instead of a
diagnostic.

Why a depth limit and not a size limit
--------------------------------------
The existing 64 MiB cap bounds *bytes*. Depth is a different axis: a few
kilobytes of ``{"a": {"a": {...}}}`` overflows the interpreter stack long before
the size cap is approached, so a size limit alone cannot prevent it. The two
limits are complementary and both are enforced.

The policy
----------
One constant, one traversal predicate, applied consistently:

* :data:`MAX_NESTING_DEPTH` is the deepest structure a cassette may contain.
* :func:`check_depth` raises :class:`~tapewright.errors.CassetteError` naming the
  offending depth, so the CLI reports an error instead of a traceback.
* :func:`walk_depth` is the guarded traversal every recursive scanner uses, so a
  parser-side check cannot be bypassed by data that arrives some other way.

The limit is deliberately generous: real cassettes in this repository nest fewer
than 30 levels. It is not a limit on total size, so a large but shallow cassette
is unaffected -- ``tests/test_deep_nesting.py`` asserts both halves.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from .errors import CassetteError

#: Deepest container nesting accepted in cassette data.
#:
#: Chosen against the interpreter rather than the file: CPython's default
#: recursion limit is 1000 and several library routines recurse two frames per
#: level (a walker plus a generator), so ~200 keeps a wide safety margin while
#: staying far above any realistic cassette.
MAX_NESTING_DEPTH = 200


def depth_of(value: Any, *, limit: int = MAX_NESTING_DEPTH) -> int:
    """Return the nesting depth of ``value``, giving up once ``limit`` is passed.

    Iterative, so measuring a pathological input cannot itself overflow the
    stack. Returns ``limit + 1`` when the value is deeper than ``limit``.
    """
    if not isinstance(value, dict | list | tuple):
        return 0
    # The root container is depth 1; a leaf is depth 0. This matches the way the
    # walker below numbers levels, so `check_depth` and `walk_depth` agree.
    deepest = 0
    stack: list[tuple[Any, int]] = [(value, 1)]
    while stack:
        node, depth = stack.pop()
        if depth > deepest:
            deepest = depth
            if deepest > limit:
                return limit + 1
        if isinstance(node, dict):
            children: list[Any] = list(node.values())
        elif isinstance(node, list | tuple):
            children = list(node)
        else:  # pragma: no cover - only containers are pushed
            children = []
        for child in children:
            if isinstance(child, dict | list | tuple):
                stack.append((child, depth + 1))
    return deepest


def check_depth(value: Any, *, where: str, limit: int = MAX_NESTING_DEPTH) -> None:
    """Raise :class:`CassetteError` if ``value`` nests deeper than ``limit``.

    ``where`` names the location for the message (usually the file), because a
    bare "too deep" is not actionable.
    """
    measured = depth_of(value, limit=limit)
    if measured > limit:
        raise CassetteError(
            f"{where} nests deeper than {limit} levels",
            hint=(
                "A cassette is data, not code: this depth is almost certainly "
                "hostile or corrupt. Re-record it, or raise "
                "tapewright.depth.MAX_NESTING_DEPTH if you really meant it."
            ),
        )


def walk_depth(root: Any, *, limit: int = MAX_NESTING_DEPTH) -> Iterator[tuple[Any, int]]:
    """Yield ``(node, depth)`` iteratively, refusing to exceed ``limit``.

    Recursive scanners use this instead of recursing themselves, so they inherit
    the bound for free and cannot be the thing that overflows.
    """
    # Numbering matches :func:`depth_of`: the root container is level 1, so a
    # tree accepted by ``check_depth`` is walked without tripping this guard.
    stack: list[tuple[Any, int]] = [(root, 1)]
    while stack:
        node, depth = stack.pop()
        # Only containers count toward the limit, matching ``depth_of``: a leaf
        # sitting directly under a container at the limit is one level *below*
        # it, not an extra level of nesting.
        if depth > limit and isinstance(node, dict | list | tuple):
            raise CassetteError(f"structure nests deeper than {limit} levels")
        yield node, depth
        if isinstance(node, dict):
            for child in node.values():
                stack.append((child, depth + 1))
        elif isinstance(node, list | tuple):
            for child in node:
                stack.append((child, depth + 1))


__all__ = ["MAX_NESTING_DEPTH", "check_depth", "depth_of", "walk_depth"]
