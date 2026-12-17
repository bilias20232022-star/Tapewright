"""Compare two recordings of the same agent, and say what actually changed.

The question a maintainer asks after editing an agent is not "did the JSON
change?" — it always does — but "*did the agent behave differently?*" This
module answers that in terms the reviewer can act on: which model calls, which
tool calls, which arguments, which sequence.

Design choices
--------------
* **Volatile fields are ignored by default.** ``created_at``, ``updated_at``,
  response ids and the tapewright version differ between any two recordings and
  would drown the signal. They are stripped before comparison, and callers can
  add their own ignores.
* **Model text is compared exactly, tool arguments structurally.** A model that
  rewords an answer is a behaviour change worth seeing; a tool argument dict
  that is the same dict in a different key order is not.
* **Nothing is claimed as "improved" or "broken".** The diff reports, the human
  judges. See ``docs/behaviour-diff.md``.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from .tools import ToolCall

#: Keys that differ on every run and never represent behaviour.
VOLATILE_KEYS = frozenset(
    {
        "created_at",
        "updated_at",
        "tapewright_version",
        "updated_by",
        "schema_version",
        "checksum",
    }
)


@dataclass(slots=True)
class Change:
    """One behavioural difference between two recordings."""

    kind: str  # "model" | "tool" | "sequence" | "meta"
    step: int
    summary: str
    before: Any = None
    after: Any = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "step": self.step,
            "summary": self.summary,
            "before": self.before,
            "after": self.after,
        }

    def render(self) -> str:
        return f"[{self.kind} #{self.step}] {self.summary}"


@dataclass(slots=True)
class BehaviourDiff:
    """Result of comparing two cassettes."""

    changes: list[Change] = field(default_factory=list)
    left: str = ""
    right: str = ""
    left_model_calls: int = 0
    right_model_calls: int = 0
    left_tool_calls: int = 0
    right_tool_calls: int = 0

    @property
    def identical(self) -> bool:
        return not self.changes

    def of_kind(self, kind: str) -> list[Change]:
        return [c for c in self.changes if c.kind == kind]

    def to_dict(self) -> dict[str, Any]:
        return {
            "left": self.left,
            "right": self.right,
            "identical": self.identical,
            "model_calls": {"left": self.left_model_calls, "right": self.right_model_calls},
            "tool_calls": {"left": self.left_tool_calls, "right": self.right_tool_calls},
            "changes": [c.to_dict() for c in self.changes],
        }

    def summary(self) -> str:
        if self.identical:
            return "no behavioural changes"
        parts: list[str] = []
        for kind in ("sequence", "model", "tool", "meta"):
            count = len(self.of_kind(kind))
            if count:
                parts.append(f"{count} {kind}")
        return f"{len(self.changes)} change(s): " + ", ".join(parts)


def compare(
    left_interactions: list[Any],
    right_interactions: list[Any],
    *,
    left_tools: list[ToolCall] | None = None,
    right_tools: list[ToolCall] | None = None,
    ignore: frozenset[str] | set[str] = frozenset(),
    left_label: str = "left",
    right_label: str = "right",
) -> BehaviourDiff:
    """Compare two recordings. ``left`` is the baseline, ``right`` the candidate."""
    diff = BehaviourDiff(
        left=left_label,
        right=right_label,
        left_model_calls=len(left_interactions),
        right_model_calls=len(right_interactions),
        left_tool_calls=len(left_tools or []),
        right_tool_calls=len(right_tools or []),
    )
    ignored = VOLATILE_KEYS | frozenset(ignore)

    if len(left_interactions) != len(right_interactions):
        diff.changes.append(
            Change(
                kind="sequence",
                step=0,
                summary=(
                    f"model call count changed: {len(left_interactions)} -> "
                    f"{len(right_interactions)}"
                ),
                before=len(left_interactions),
                after=len(right_interactions),
            )
        )

    for index, (before, after) in enumerate(
        zip(left_interactions, right_interactions, strict=False), start=1
    ):
        _compare_request(diff, index, before, after, ignored)
        _compare_response(diff, index, before, after)

    _compare_tools(diff, list(left_tools or []), list(right_tools or []))
    return diff


def _strip(value: Any, ignored: frozenset[str]) -> Any:
    if isinstance(value, dict):
        return {k: _strip(v, ignored) for k, v in value.items() if k not in ignored}
    if isinstance(value, list):
        return [_strip(v, ignored) for v in value]
    return value


def _compare_request(
    diff: BehaviourDiff, index: int, before: Any, after: Any, ignored: frozenset[str]
) -> None:
    # The endpoint is checked independently of the body: an agent switched
    # between /responses and /chat/completions is a behaviour change even when
    # the payload is byte-identical.
    path_before = before.request.get("path")
    path_after = after.request.get("path")
    if path_before != path_after:
        diff.changes.append(
            Change(
                kind="model",
                step=index,
                summary=f"endpoint changed: {path_before} -> {path_after}",
                before=path_before,
                after=path_after,
            )
        )
    left = _strip(before.request.get("body"), ignored)
    right = _strip(after.request.get("body"), ignored)
    if left == right:
        return
    # A body that is not an object (a list, a scalar) has no fields to compare
    # key by key. Comparing the shapes directly is the only honest report; the
    # alternative -- iterating a list and calling `.get` on its elements --
    # raised AttributeError out of the CLI.
    if not isinstance(left, dict) or not isinstance(right, dict):
        diff.changes.append(
            Change(
                kind="model",
                step=index,
                summary="request body shape changed",
                before=_truncate(left),
                after=_truncate(right),
            )
        )
        return
    for key in sorted(set(left) | set(right)):
        if left.get(key) != right.get(key):
            diff.changes.append(
                Change(
                    kind="model",
                    step=index,
                    summary=f"request field {key!r} changed",
                    before=_truncate((left or {}).get(key)),
                    after=_truncate((right or {}).get(key)),
                )
            )


def _compare_response(diff: BehaviourDiff, index: int, before: Any, after: Any) -> None:
    from .core import response_text

    if before.status != after.status:
        diff.changes.append(
            Change(
                kind="model",
                step=index,
                summary=f"response status changed: {before.status} -> {after.status}",
                before=before.status,
                after=after.status,
            )
        )
    text_before = response_text(before.response_body)
    text_after = response_text(after.response_body)
    if text_before != text_after:
        diff.changes.append(
            Change(
                kind="model",
                step=index,
                summary="model text changed",
                before=_truncate(text_before),
                after=_truncate(text_after),
            )
        )


def _compare_tools(diff: BehaviourDiff, left: list[ToolCall], right: list[ToolCall]) -> None:
    if len(left) != len(right):
        diff.changes.append(
            Change(
                kind="sequence",
                step=0,
                summary=f"tool call count changed: {len(left)} -> {len(right)}",
                before=len(left),
                after=len(right),
            )
        )
    left_names = [t.name for t in left]
    right_names = [t.name for t in right]
    if left_names != right_names:
        diff.changes.append(
            Change(
                kind="sequence",
                step=0,
                summary="tool sequence changed",
                before=left_names,
                after=right_names,
            )
        )
    for index, (before, after) in enumerate(zip(left, right, strict=False), start=1):
        if before.name != after.name:
            diff.changes.append(
                Change(
                    kind="tool",
                    step=index,
                    summary=f"tool changed: {before.name} -> {after.name}",
                    before=before.name,
                    after=after.name,
                )
            )
            continue
        if before.arguments != after.arguments:
            diff.changes.append(
                Change(
                    kind="tool",
                    step=index,
                    summary=f"arguments for {before.name!r} changed",
                    before=_truncate(before.arguments),
                    after=_truncate(after.arguments),
                )
            )
        if before.ok != after.ok:
            diff.changes.append(
                Change(
                    kind="tool",
                    step=index,
                    summary=f"{before.name!r} success changed: {before.ok} -> {after.ok}",
                    before=before.ok,
                    after=after.ok,
                )
            )
        elif before.result != after.result:
            diff.changes.append(
                Change(
                    kind="tool",
                    step=index,
                    summary=f"result of {before.name!r} changed",
                    before=_truncate(before.result),
                    after=_truncate(after.result),
                )
            )


def _truncate(value: Any, limit: int = 400) -> Any:
    if isinstance(value, str):
        return value if len(value) <= limit else value[:limit] + "…"
    rendered = json.dumps(value, sort_keys=True, default=str)
    if len(rendered) <= limit:
        return value
    return rendered[:limit] + "…"


__all__ = ["VOLATILE_KEYS", "BehaviourDiff", "Change", "compare"]
