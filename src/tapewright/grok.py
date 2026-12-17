"""Grok API access that is recorded on first use and deterministic afterwards.

The public surface is deliberately small::

    grok.ask(prompt)                 -> str
    grok.json(prompt, schema)        -> dict
    grok.plan(task)                  -> Plan
    grok.fix(problem, *, tests=None) -> FixResult
    grok.tool_call(...)              -> function-calling round trip

Every method routes through :class:`tapewright.core.Tapewright`, so the same
code runs live while recording and offline while replaying. Nothing in this
module is Grok-specific except the request shape; the transport is pluggable.

Verified against the Grok API docs on 2026-12-11:
* ``POST /v1/responses`` is the primary interface (``/v1/chat/completions`` is
  the older, deprecated-in-docs sibling). We default to Responses.
* Function tools are declared in the Responses ``tools`` format
  (``{"type": "function", "name", "description", "parameters"}``).
* Structured output uses ``text.format = {"type": "json_schema", ...}`` and is
  schema-guaranteed for supported keywords.
"""

from __future__ import annotations

import json as jsonlib
import os
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .config import Config
from .core import Interaction, Snapshots, Tapewright, extract_tool_calls, response_text
from .errors import CacheMissError, ConfigError, DuplicateCallSealError, TapewrightError
from .identity import RequestIdentity, request_identity
from .tools import RecordedToolError, ToolReplayError
from .transport import HttpTransport, Response, Transport
from .unidiff import PatchError, apply_patch, diffstat

DEFAULT_MODEL = "grok-4.7"
DEFAULT_BASE_URL = "https://api.x.ai/v1"

PLAN_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "summary": {"type": "string", "description": "One sentence describing the change."},
        "steps": {
            "type": "array",
            "minItems": 1,
            "maxItems": 12,
            "items": {
                "type": "object",
                "properties": {
                    "file": {"type": "string", "description": "Path relative to the repo root."},
                    "intent": {"type": "string"},
                },
                "required": ["file", "intent"],
                "additionalProperties": False,
            },
        },
        "risk": {"type": "string", "enum": ["low", "medium", "high"]},
    },
    "required": ["summary", "steps", "risk"],
    "additionalProperties": False,
}

PLANNER_PROMPT = (
    "You are the planning stage of an automated repair agent. "
    "Read the problem statement and repository context, then produce a minimal, "
    "ordered plan. Only name files that exist in the provided context, or a new "
    "file whose path you state precisely. Do not write code yet."
)

FIXER_PROMPT = (
    "You are the repair stage of an automated coding agent. "
    "Given the problem statement, the plan, and the repository context, output ONLY "
    "a unified diff (git format) that applies cleanly to the files shown. "
    "Preserve indentation exactly. Include 3 lines of context. Do not use file "
    "modes, renames, or binary patches. If the current code already satisfies the "
    "problem, reply with the single word NO_PATCH."
)


# ---------------------------------------------------------------------------
# Data types
# ---------------------------------------------------------------------------


@dataclass(slots=True, frozen=True)
class Plan:
    summary: str
    steps: tuple[tuple[str, str], ...]
    risk: str

    def files(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys(path for path, _ in self.steps))

    def to_dict(self) -> dict[str, Any]:
        return {
            "summary": self.summary,
            "steps": [{"file": f, "intent": i} for f, i in self.steps],
            "risk": self.risk,
        }


@dataclass(slots=True, frozen=True)
class FixResult:
    plan: Plan
    patch: str
    applied: tuple[str, ...]
    added: int
    removed: int
    model: str
    calls: int
    dry_run: bool = False

    @property
    def empty(self) -> bool:
        return not self.patch.strip()

    def summary(self) -> str:
        if self.empty:
            return "no patch produced (model reported the code already satisfies the problem)"
        files = ", ".join(self.applied) or "no files"
        verb = "would change" if self.dry_run else "changed"
        return f"{verb} {files} (+{self.added}/-{self.removed})"


@dataclass(slots=True, frozen=True)
class ToolCall:
    name: str
    args: dict[str, Any]
    call_id: str


# ---------------------------------------------------------------------------
# Client
# ---------------------------------------------------------------------------


class GrokClient:
    """Record/replay-aware Grok client.

    Args:
        api_key: Defaults to ``XAI_API_KEY``. Never required in replay mode.
        model: Defaults to ``GROK_MODEL`` or ``grok-4.7``.
        tape: A :class:`Tapewright` instance; created from the environment when
            omitted.
        transport: Anything implementing ``post_json``; defaults to HTTP.
        base_url: API root, e.g. a proxy or a regional endpoint.
        api_style: ``"responses"`` (default) or ``"chat"``.
        server_side_state: How multi-turn tool calls are continued.

            ``"client"`` (default) resends the conversation inline and sets
            ``store: false``, so xAI holds no conversation state for the run.

            ``"previous_response_id"`` sends only the tool results and a
            ``previous_response_id``. This is the shape xAI's own documentation
            uses, and it is cheaper in tokens, but it *requires* the previous
            response to be stored server-side: ``store`` defaults to ``true`` and
            responses are retained for 30 days.

            Neither setting is a general privacy guarantee — a request body is
            still transmitted, and it is still logged somewhere. What this
            controls is whether the *conversation* is retained as a retrievable
            object on xAI's side.
    """

    def __init__(
        self,
        *,
        api_key: str | None = None,
        model: str | None = None,
        tape: Tapewright | None = None,
        transport: Transport | None = None,
        base_url: str | None = None,
        api_style: str = "responses",
        config: Config | None = None,
        cwd: Path | str | None = None,
        warmup: Sequence[dict[str, Any]] | None = None,
        server_side_state: str = "client",
    ) -> None:
        if server_side_state not in {"client", "previous_response_id"}:
            raise ConfigError(
                "server_side_state must be 'client' or 'previous_response_id', "
                f"got {server_side_state!r}"
            )
        self.server_side_state = server_side_state
        self.config = config or (tape.config if tape else Config.from_env())
        self.tape = tape or Tapewright(config=self.config)
        self._warmup = list(warmup or [])
        self.model = (
            model or os.environ.get("GROK_MODEL") or self._recorded_model() or DEFAULT_MODEL
        )
        self.base_url = base_url or os.environ.get("GROK_API_BASE") or DEFAULT_BASE_URL
        if api_style not in {"responses", "chat"}:
            raise ConfigError("api_style must be 'responses' or 'chat'")
        self.api_style = api_style
        self._api_key = api_key
        self._transport = transport
        self.cwd = Path(cwd or os.getcwd())
        self._sealed: set[str] | None = None
        if self.tape.is_sealed():
            self._sealed = set(self.tape.snapshots(scope="all").cache_keys())

        if self.tape.mode in {"replay", "once"}:
            self.tape.lock()
            self._replay_warmup()
        elif self.tape.mode == "record":
            for body in self._warmup:
                self._post(dict(body))

    # -- startup alignment --------------------------------------------------
    def _replay_warmup(self) -> None:
        """Replay interactions the original run made before this client existed.

        Tooling such as ``tapewright inspect`` knows a cassette, not the program
        that wrote it. Honouring the recorded startup calls aligns the cursor
        exactly, so offline inspection is faithful to the original run.
        """
        for body in self._warmup:
            full = {"model": self.model, "store": False, **body}
            self._post(full)

    def _privacy_fields(self) -> dict[str, Any]:
        """The ``store`` flag to send, given the configured posture.

        ``store`` defaults to **true** upstream, so omitting it is not neutral —
        it opts into 30-day retention. Every request this client builds therefore
        states it explicitly rather than relying on a default that changed the
        last time nobody looked.
        """
        return {"store": self.server_side_state == "previous_response_id"}

    def _recorded_model(self) -> str | None:
        """The model a cassette was recorded with, if it says so.

        The model is part of every request fingerprint, so defaulting the replay
        client to the recorded model removes a whole class of accidental
        "cache miss" confusion without hiding a real change: pass ``model=`` (or
        ``GROK_MODEL``) explicitly and a mismatch still fails loudly.
        """
        try:
            provenance = self.tape._open().meta.get("provenance") or {}
        except TapewrightError:
            return None
        model = provenance.get("model")
        return model if isinstance(model, str) and model else None

    # -- credentials --------------------------------------------------------
    @property
    def api_key(self) -> str:
        if self._api_key:
            return self._api_key
        key = os.environ.get("XAI_API_KEY")
        if not key:
            raise ConfigError(
                "XAI_API_KEY is not set and mode is "
                f"{self.tape.mode!r}. Replay mode needs no key; live/record modes do.",
                hint="export XAI_API_KEY=... (see https://console.x.ai). Never commit it.",
            )
        return key

    @property
    def transport(self) -> Transport:
        if self._transport is None:
            self._transport = HttpTransport(
                self.base_url,
                timeout=self.config.timeout,
                max_retries=self.config.max_retries,
                # One opt-in covers both ambiguous sources — a broken connection
                # and a 5xx that may have completed — because both mean "we do not
                # know whether this ran", and both risk a duplicate paid call.
                retry_uncertain=_env_flag("TAPEWRIGHT_RETRY_UNCERTAIN"),
                retry_ambiguous=_env_flag("TAPEWRIGHT_RETRY_UNCERTAIN"),
            )
        return self._transport

    @property
    def offline(self) -> bool:
        return self.tape.mode in {"replay", "once"}

    # -- low level ----------------------------------------------------------
    def _headers(self) -> dict[str, str]:
        """The headers this client would send.

        In replay mode no credential is required: the cassette is on disk and the
        call is offline, so insisting on ``XAI_API_KEY`` made a documented
        guarantee ("replay needs no key") untrue. The header is simply absent,
        and the request identity then carries no credential -- which is exactly
        right, because no credential is being presented.

        In record and live mode the key is required, as before.
        """
        headers = {"content-type": "application/json"}
        # Use the credential this client would actually present, from either
        # source (explicit or XAI_API_KEY). Consulting only `self._api_key` made
        # replay compute a different cache key than record whenever the key came
        # from the environment -- the identity stopped covering the credential it
        # was supposed to cover.
        key = self._api_key or os.environ.get("XAI_API_KEY")
        if key:
            headers = {"authorization": f"Bearer {key}", **headers}
        return headers

    def _path(self) -> str:
        return "/responses" if self.api_style == "responses" else "/chat/completions"

    def _identity(
        self, path: str, body: dict[str, Any], headers: Mapping[str, str]
    ) -> RequestIdentity:
        """The request identity for a call this client is about to make.

        The HTTPX adapter derives this from a live request; this client builds its
        own requests, so it must build the same structure from the same fields.
        Returning ``None`` here was finding F-4.6-03: the adapter-side fix did not
        reach this module, and a credential-bearing client kept a credential-blind
        key.
        """
        # A malformed base_url is tolerated here on purpose: `request_identity`
        # treats an unparseable URL as an opaque path rather than raising, and
        # the redaction layer is what reports a bad URL. Raising from here would
        # turn a redaction test fixture into a crash.
        try:
            return request_identity(
                method="POST",
                url=self.base_url.rstrip("/") + path,
                headers=list(headers.items()),
                body=dict(body),
            )
        except ValueError:
            # ``request_identity`` is deliberately strict: an unparseable URL is
            # an identity it cannot establish, and guessing would be worse. This
            # client's contract is different -- a malformed base_url must be
            # reported by the redaction layer as a credential-free path, not
            # crash a caller mid-call (tests/test_n1_n2_redaction.py pins that).
            # So the URL degrades to an opaque path and the identity is built
            # from what can still be established.
            return request_identity(
                method="POST",
                url="https://invalid.invalid/" + path.lstrip("/"),
                headers=list(headers.items()),
                body=dict(body),
            )

    def _post(self, body: dict[str, Any], *, key_parts: Sequence[Any] = ()) -> dict[str, Any]:
        """One model call through the record/replay state machine."""
        path = self._path()
        request = {"path": path, "body": dict(body)}
        # F-4.6-03: this client puts `Authorization: Bearer <key>` on the wire but
        # used to compute its cache key without it, so two API keys produced one
        # key and one tenant could replay another's response. The credential and
        # the request identity are now both supplied, exactly as the HTTPX adapter
        # does it, so the shared policy in Tapewright applies here too.
        headers = self._headers()
        identity = self._identity(path, body, headers)
        cache_key = self.tape.key_for(
            request, headers=headers, extra=tuple(key_parts), identity=identity
        )
        mode = self.tape.mode

        if mode in {"replay", "once"}:
            # N6: before anything is served, refuse a cassette whose key cannot
            # identify this request. Checked here, ahead of the cursor, so a
            # refusal consumes nothing and retrying with a key still works.
            # The identity and the credential headers must be supplied here too:
            # without them this check saw a credential-free request, so a keyed
            # cassette was judged safe by an unkeyed rule. It was already
            # recording with the credential in the key, which made record and
            # replay disagree about the same call.
            self.tape.assert_replay_safe(
                request, headers=headers, cache_key=cache_key, identity=identity
            )
            if self._sealed is not None and cache_key not in self._sealed:
                raise DuplicateCallSealError(
                    "replay reached a model call outside the sealed interaction set",
                    hint=(
                        "A sealed cassette contains exactly the calls made when it was "
                        "recorded. A new call means the agent took a different path. "
                        "Re-record with TAPEWRIGHT_MODE=record to accept it."
                    ),
                )
            try:
                interaction = self.tape.replay(cache_key)
            except CacheMissError:
                # ``record_misses`` was documented, configurable from the
                # environment, and threaded through ``wrap`` -- and then never
                # read by anything. A user who set it got a miss error anyway, so
                # the documented behaviour simply did not exist. Honouring it
                # here is what makes "replay, but go live and record what is
                # missing" true.
                if not self.config.record_misses or not self.transport:
                    raise
                response = self.transport.post_json(path, body, self._headers())
                if response.ok:
                    self._record_exchange(request, response, key_parts, identity)
                if not response.ok:
                    raise _api_error(response.status, response.body) from None
                return response.body
            if interaction.status >= 400:
                raise _api_error(interaction.status, interaction.response_body)
            return interaction.response_body

        response = self.transport.post_json(path, body, self._headers())
        if mode in {"record", "once"} and response.ok:
            self._record_exchange(request, response, key_parts, identity)
        if not response.ok and not (mode == "record" and response.status in {400, 422}):
            raise _api_error(response.status, response.body)
        return response.body

    def _record_exchange(
        self,
        request: dict[str, Any],
        response: Any,
        key_parts: Sequence[Any],
        identity: RequestIdentity | None = None,
    ) -> None:
        """Store one exchange, redacting provenance as it is written.

        F-15: provenance was built from ``base_url`` raw, so a proxy URL of the
        form ``https://user:password@proxy.example.com/v1`` was written into the
        cassette verbatim. The redactor ran on interactions and metadata but the
        provenance dict was assigned directly, and a credential in a *URL* is
        exactly the shape the scrubber is weakest at. Redacting at write time
        means the secret never reaches the file, rather than being cleaned up by
        a later ``scrub`` that somebody has to remember to run.
        """
        raw_provenance = {
            "api": self.base_url,
            "model": self.model,
            "style": self.api_style,
            # ``server_side_state`` changes the body (``store`` versus
            # ``previous_response_id``), so it belongs in the fingerprint even
            # though it is not a URL or a model name.
            "state": self.server_side_state,
        }
        scrubbed = self.tape.redactor.value(raw_provenance)
        # ``value`` is typed ``object`` because it walks arbitrary JSON; this
        # dict-of-str is a known shape, so restore it rather than widening the
        # provenance type or sprinkling casts at every call site.
        self.tape.provenance = (
            {str(k): str(v) for k, v in scrubbed.items()}
            if isinstance(scrubbed, dict)
            else raw_provenance
        )
        self.tape.record(
            request=request,
            response_body=response.body,
            status=response.status,
            headers=_stable_headers(response.headers),
            extra_key_parts=key_parts,
            request_headers=self._headers(),
            # The same identity the key was computed from. Without it the stored
            # key was derived from a different view of the request than the one
            # replay looks up, so a keyed cassette could never be found again.
            identity=identity,
        )

    # -- primitives ---------------------------------------------------------
    def ask(
        self,
        prompt: str,
        *,
        system: str | None = None,
        temperature: float | None = None,
        max_output_tokens: int | None = None,
        tools: Sequence[Mapping[str, Any]] | None = None,
        tool_choice: Any | None = None,
    ) -> str:
        """Free-form completion. Returns assistant text."""
        body = self._build_body(
            prompt,
            system=system,
            temperature=temperature,
            max_output_tokens=max_output_tokens,
            tools=tools,
            tool_choice=tool_choice,
        )
        payload = self._post(body, key_parts=[self.api_style])
        text = response_text(payload)
        if not text and payload.get("error"):
            raise _api_error(int(payload.get("status", 500)), payload)
        return text

    def json(
        self,
        prompt: str,
        schema: Mapping[str, Any],
        *,
        system: str | None = None,
        name: str = "result",
        max_output_tokens: int | None = None,
    ) -> dict[str, Any]:
        """Schema-constrained JSON. Raises if the model returns non-JSON."""
        body = self._build_body(
            prompt,
            system=system,
            max_output_tokens=max_output_tokens,
            response_format={"type": "json_schema", "name": name, "schema": dict(schema)},
        )
        payload = self._post(body, key_parts=["json", name])
        text = response_text(payload)
        if not text.strip():
            raise TapewrightError("model returned an empty structured response")
        try:
            parsed = jsonlib.loads(_strip_code_fence(text))
        except jsonlib.JSONDecodeError as exc:
            raise TapewrightError(
                f"model returned invalid JSON for schema {name!r}: {exc}",
                hint=text[:400],
            ) from exc
        if not isinstance(parsed, dict):
            raise TapewrightError(f"expected a JSON object for schema {name!r}")
        return parsed

    def tool_call(
        self,
        prompt: str,
        functions: Mapping[str, Callable[..., Any]],
        *,
        declarations: Sequence[Mapping[str, Any]] | None = None,
        system: str | None = None,
        max_rounds: int = 4,
        project: Callable[[Any], Any] | None = None,
    ) -> str:
        """Run a function-calling loop locally until the model answers.

        ``functions`` maps tool name to a callable taking keyword arguments.
        ``declarations`` supplies JSON schemas; when omitted, no schema is sent
        (only useful for smoke tests — always pass declarations in production).

        **Tool bodies are not executed in replay modes.** Each call is served
        from the cassette's tool ledger instead, so replaying a recorded agent
        cannot send a second email, charge a second card, or write a second file.
        ``project`` controls how a tool's return value is stored (default:
        :func:`tapewright.tools.default_projection`).
        """
        ledger = self.tape.ledger()
        if project is not None:
            ledger._project_raw = project
        if max_rounds < 1:
            raise ConfigError("max_rounds must be >= 1")
        decls = list(declarations or [])
        names = {d.get("name") for d in decls}
        unknown = set(functions) - names
        if decls and unknown:
            raise ConfigError(f"functions without declarations: {sorted(unknown)}")

        messages: list[dict[str, Any]] = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": prompt})

        for _ in range(max_rounds):
            if self.api_style == "responses":
                body: dict[str, Any] = {
                    "model": self.model,
                    "input": messages,
                    **self._privacy_fields(),
                }
                if decls:
                    body["tools"] = decls
            else:
                body = {"model": self.model, "messages": messages}
                if decls:
                    body["tools"] = [{"type": "function", "function": d} for d in decls]
            payload = self._post(body, key_parts=["tool"])
            calls = extract_tool_calls(payload)
            if not calls:
                return response_text(payload)

            # Keep the assistant turn in the transcript so the client-state path
            # can resend the whole exchange. `outputs` carries the call/result
            # pairs, which is all the previous_response_id path needs to send.
            outputs: list[dict[str, Any]] = []
            for call in calls:
                name = call.get("name") or ""
                if name not in functions:
                    outputs.append(
                        {
                            "type": "function_call_output",
                            "call_id": call.get("call_id"),
                            "output": jsonlib.dumps({"error": f"unknown tool {name!r}"}),
                        }
                    )
                    continue
                try:
                    raw_arguments = call.get("arguments")
                    # The Responses API sends arguments as a JSON string, but a
                    # cassette (or a caller of the library) may carry an already
                    # parsed object. ``json.loads`` on a dict raises TypeError,
                    # which escaped this handler and aborted the whole loop.
                    args = (
                        raw_arguments
                        if isinstance(raw_arguments, dict)
                        else jsonlib.loads(raw_arguments or "{}")
                    )
                    if not isinstance(args, dict):
                        raise ValueError("arguments must be a JSON object")
                except (TypeError, ValueError) as exc:
                    result = {"error": f"invalid arguments for {name!r}: {exc}"}
                else:
                    # Recorded (or live) through the ledger. In replay the real
                    # function is never called; its recorded result is returned.
                    # A tool that raises is *recorded as a failure* and reported
                    # to the model, so the agent can recover — that is the same
                    # contract the loop had before the ledger existed.
                    try:
                        result = self.tape.ledger().call(
                            name,
                            args,
                            lambda n=name, a=args: functions[n](**a),
                        )
                    except ToolReplayError:
                        raise  # a replay mismatch is a test failure, not a tool error
                    except RecordedToolError as exc:
                        # Reproduce the *exact* text the model saw when the call
                        # was recorded. ``recorded_output`` already carries the
                        # exception type ("ValueError: kaboom"); rebuilding the
                        # string from the wrapper's message produced
                        # "ValueError: tool 'x' raised when recorded: ValueError:
                        # kaboom", which no longer matched the recording. The
                        # transcript changed, so the next request fingerprinted
                        # differently and replay died with CacheMissError -- the
                        # agent's error path could not be replayed at all.
                        result = {"error": exc.recorded_output}
                    except Exception as exc:
                        result = {"error": f"{type(exc).__name__}: {exc}"}
                outputs.append(
                    {
                        "type": "function_call_output",
                        "call_id": call.get("call_id"),
                        "output": jsonlib.dumps(result, default=str),
                    }
                )

            if self.api_style == "responses":
                # Extend the transcript only after the loop, so the client-state path
                # resends call/results in the order the model produced them.
                turn = payload.get("output") or []
                if isinstance(turn, list):
                    messages = [*messages, *[item for item in turn if isinstance(item, dict)]]
                messages = [*messages, *outputs]
                if self.server_side_state == "previous_response_id":
                    # Cheaper: send only the results and reference the stored
                    # response. Requires store=true, which is why the flag is set
                    # together with this branch and never independently.
                    body = {
                        "model": self.model,
                        "input": outputs,
                        "previous_response_id": payload.get("id"),
                        **self._privacy_fields(),
                    }
                else:
                    # Default: resend the whole exchange so the conversation is
                    # not retained as a retrievable object upstream. `messages`
                    # holds the assistant turn and every call/result pair.
                    body = {
                        "model": self.model,
                        "input": messages,
                        **self._privacy_fields(),
                    }
                if decls:
                    body["tools"] = decls
            else:
                assistant = (payload.get("choices") or [{}])[0].get("message") or {}
                tool_messages = [
                    {
                        "role": "tool",
                        "tool_call_id": o["call_id"],
                        "content": o["output"],
                    }
                    for o in outputs
                ]
                # Keep the full conversation so the model sees the original task.
                messages = [*messages, assistant, *tool_messages]
                body = {"model": self.model, "messages": messages}
                if decls:
                    body["tools"] = [{"type": "function", "function": d} for d in decls]
            payload = self._post(body, key_parts=["tool"])
            last = payload
            if not extract_tool_calls(last):
                return response_text(last)
        raise TapewrightError(f"tool loop exceeded {max_rounds} rounds")

    # -- agent-level workflows ---------------------------------------------
    def plan(
        self,
        problem: str,
        *,
        context: Mapping[str, str] | None = None,
        tests: str | None = None,
    ) -> Plan:
        """Ask Grok for a structured repair plan."""
        prompt = _plan_prompt(problem, context or {}, tests)
        raw = self.json(prompt, PLAN_SCHEMA, system=PLANNER_PROMPT, name="plan")
        try:
            return Plan(
                summary=str(raw["summary"]),
                steps=tuple((str(s["file"]), str(s["intent"])) for s in raw["steps"]),
                risk=str(raw["risk"]),
            )
        except (KeyError, TypeError) as exc:
            raise TapewrightError(f"plan response did not match schema: {exc}") from exc

    def fix(
        self,
        problem: str,
        *,
        context: Mapping[str, str] | None = None,
        tests: str | None = None,
        apply: bool | None = None,
        dry_run: bool = False,
    ) -> FixResult:
        """Plan, generate a patch, validate it, and (optionally) apply it.

        ``apply`` defaults to True when not in replay mode; replay never mutates
        the tree because a replayed patch proves nothing about the current code.
        """
        context = dict(context or {})
        plan = self.plan(problem, context=context, tests=tests)
        prompt = _fix_prompt(problem, plan, context, tests)
        raw = self.ask(prompt, system=FIXER_PROMPT)
        patch = "" if raw.strip().upper().startswith("NO_PATCH") else raw
        added, removed = diffstat(patch) if patch else (0, 0)

        should_apply = (not self.offline) if apply is None else bool(apply)
        changed: tuple[str, ...] = ()
        if patch and (should_apply or dry_run):
            # In replay mode the working tree is *not* the tree the cassette was
            # recorded against (CI checks out a different commit, and the patch
            # may already be applied). A replayed patch therefore proves the
            # model call graph, not file applicability, so we only touch or
            # validate the tree when the caller asks for it explicitly.
            changed = tuple(apply_patch(self.cwd, patch, dry_run=dry_run))
        return FixResult(
            plan=plan,
            patch=patch,
            applied=changed,
            added=added,
            removed=removed,
            model=self.model,
            calls=self.tape.used,
            dry_run=dry_run,
        )

    # -- seal ---------------------------------------------------------------
    def seal(self) -> Snapshots:
        """Freeze the recorded call graph of this cassette.

        After sealing, replay fails loudly on any model call that was not part of
        the recording, instead of consuming a step and drifting. The cassette
        records that it is sealed, so the guarantee survives into CI.
        """
        if self.tape.mode in {"record", "once"}:
            self.tape.commit(provenance=self.tape.provenance)
        snapshots = self.tape.snapshots(scope="all")
        self._sealed = set(snapshots.cache_keys())
        self.tape.mark_sealed()
        return snapshots

    # -- internals ----------------------------------------------------------
    def _build_body(
        self,
        prompt: str,
        *,
        system: str | None,
        temperature: float | None = None,
        max_output_tokens: int | None = None,
        tools: Sequence[Mapping[str, Any]] | None = None,
        tool_choice: Any | None = None,
        response_format: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        if not isinstance(prompt, str) or not prompt.strip():
            raise ConfigError("prompt must be a non-empty string")
        if self.api_style == "responses":
            body: dict[str, Any] = {
                "model": self.model,
                "input": (
                    [{"role": "system", "content": system}, {"role": "user", "content": prompt}]
                    if system
                    else prompt
                ),
                "store": False,
            }
            if temperature is not None:
                body["temperature"] = _check_temperature(temperature)
            if max_output_tokens is not None:
                body["max_output_tokens"] = int(max_output_tokens)
            if tools:
                body["tools"] = list(tools)
            if tool_choice is not None:
                body["tool_choice"] = tool_choice
            if response_format:
                body["text"] = {"format": dict(response_format)}
            return body

        messages: list[dict[str, Any]] = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": prompt})
        body = {"model": self.model, "messages": messages}
        if temperature is not None:
            body["temperature"] = _check_temperature(temperature)
        if max_output_tokens is not None:
            body["max_tokens"] = int(max_output_tokens)
        if tools:
            body["tools"] = [{"type": "function", "function": dict(t)} for t in tools]
        if tool_choice is not None:
            body["tool_choice"] = tool_choice
        if response_format:
            body["response_format"] = {
                "type": "json_schema",
                "json_schema": {
                    "name": response_format.get("name", "result"),
                    "schema": response_format.get("schema", {}),
                    "strict": True,
                },
            }
        return body


# ---------------------------------------------------------------------------
# Convenience wrappers around a module-level default client
# ---------------------------------------------------------------------------


_default_client: GrokClient | None = None


def client() -> GrokClient:
    """The shared default client (created from the environment on first use)."""
    global _default_client
    if _default_client is None:
        _default_client = GrokClient()
    return _default_client


def wrap(
    cassette: str = "default",
    *,
    dir: str | Path | None = None,
    mode: str | None = None,
    record_misses: bool | None = None,
    model: str | None = None,
    transport: Transport | None = None,
    api_key: str | None = None,
    config: Config | None = None,
    cwd: Path | str | None = None,
    api_style: str = "responses",
) -> GrokClient:
    """Create a client bound to a cassette and install it as the default.

    This is the one-liner the workflow examples use::

        import tapewright, grok
        grok.wrap("refund-expired-card")      # records on first run
        result = grok.fix("expired cards return 500", context=files)
        result = grok.fix("expired cards return 500", context=files)  # replays

    The mode comes from ``mode=`` or ``TAPEWRIGHT_MODE`` (default ``replay``).
    """
    global _default_client
    cfg = config or Config.from_env(dir=dir, mode=mode, record_misses=record_misses)
    _default_client = GrokClient(
        api_key=api_key,
        model=model,
        transport=transport,
        config=cfg,
        tape=Tapewright(cassette, config=cfg),
        cwd=cwd,
        api_style=api_style,
    )
    return _default_client


def configure(**kwargs: Any) -> GrokClient:
    """Replace the shared default client. Returns the new client."""
    global _default_client
    _default_client = GrokClient(**kwargs)
    return _default_client


def reset() -> None:
    """Drop the shared client (used between tests)."""
    global _default_client
    _default_client = None


def ask(prompt: str, **kwargs: Any) -> str:
    return client().ask(prompt, **kwargs)


def json(prompt: str, schema: Mapping[str, Any], **kwargs: Any) -> dict[str, Any]:
    return client().json(prompt, schema, **kwargs)


def plan(problem: str, **kwargs: Any) -> Plan:
    return client().plan(problem, **kwargs)


def fix(problem: str, **kwargs: Any) -> FixResult:
    return client().fix(problem, **kwargs)


def tool_call(prompt: str, functions: Mapping[str, Callable[..., Any]], **kwargs: Any) -> str:
    """Module-level :meth:`GrokClient.tool_call` on the shared client."""
    return client().tool_call(prompt, functions, **kwargs)


def seal() -> Snapshots:
    return client().seal()


def fake(responses: Mapping[str, Any] | Sequence[Any], *, model: str | None = None) -> GrokClient:
    """Build a client backed by canned responses (no network, no key).

    Useful for demoing an agent in a notebook or testing tapewright itself::

        c = tapewright.fake({"Fix": "patched!", "Plan": '{"summary": ...}'})
    """
    from .transport import FakeTransport

    items = list(responses.values()) if isinstance(responses, Mapping) else list(responses)
    queue = list(items)

    def handler(body: dict[str, Any]) -> Response:
        if not queue:
            raise TapewrightError("ran out of fake responses")
        item = queue.pop(0) if len(queue) > 1 else queue[0]
        return _to_response(item)

    return GrokClient(
        api_key="fake-key",
        model=model or DEFAULT_MODEL,
        transport=FakeTransport({"/": handler}),
        config=Config(dir=Path(".tapewright"), mode="live"),
    )


class _Blocked:
    """Context manager that makes any network use inside the block fail instantly.

    Returns by decorator or by ``with``::

        with tapewright.blocked():
            agent.run()          # any real POST raises

        @tapewright.blocked
        def test_offline(): ...
    """

    def __enter__(self) -> _Blocked:
        self._original = HttpTransport.post_json
        HttpTransport.post_json = _refuse_network  # type: ignore[method-assign]
        return self

    def __exit__(self, *exc: object) -> None:
        HttpTransport.post_json = self._original  # type: ignore[method-assign]

    def __call__(self, fn: Callable[..., Any]) -> Callable[..., Any]:
        """Support the decorator form without a second public name."""
        import functools

        @functools.wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            with _Blocked():
                return fn(*args, **kwargs)

        return wrapper


def _refuse_network(
    self: Any, path: str, body: dict[str, Any], headers: Mapping[str, str]
) -> Response:
    raise TapewrightError(f"network access attempted in an offline test: POST {path}")


def blocked(fn: Callable[..., Any] | None = None) -> Any:
    """Make Tapewright's own HTTP transport fail. Usable as a context manager or decorator.

    Use it to prove a replay path does not reach for ``HttpTransport`` rather
    than assuming it::

        with tapewright.blocked():
            result = player.tool_call(...)      # replay must not need a socket

        @tapewright.blocked
        def test_offline(): ...

    This is a narrow guard, not a process-wide network sandbox: it patches
    ``HttpTransport.post_json`` only. External clients (``httpx``, the OpenAI
    SDK, ``requests``) and raw sockets are unaffected.
    """
    if fn is None:
        return _Blocked()
    return _Blocked()(fn)


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _to_response(item: Any) -> Response:
    """Accept a string, dict, or Response and normalise to a Responses payload."""
    if isinstance(item, Response):
        return item
    if isinstance(item, str):
        return Response(
            status=200,
            body={
                "id": "fake",
                "object": "response",
                "model": "fake",
                "output": [
                    {
                        "type": "message",
                        "id": "msg_fake",
                        "role": "assistant",
                        "content": [{"type": "output_text", "text": item}],
                    }
                ],
            },
            headers={},
        )
    if isinstance(item, dict):
        if "output" in item or "choices" in item:
            return Response(status=200, body=item, headers={})
        return Response(
            status=200,
            body={
                "id": "fake",
                "object": "response",
                "model": "fake",
                "output": [
                    {
                        "type": "message",
                        "id": "msg_fake",
                        "role": "assistant",
                        "content": [{"type": "output_text", "text": jsonlib.dumps(item)}],
                    }
                ],
            },
            headers={},
        )
    raise TapewrightError(f"unsupported fake response type: {type(item).__name__}")


def _env_flag(name: str) -> bool:
    """Read a boolean environment variable. Anything but an explicit yes is no."""
    return os.environ.get(name, "").strip().lower() in {"1", "true", "yes", "on"}


def _stable_headers(headers: Mapping[str, str]) -> dict[str, str]:
    keep = ("x-request-id", "x-model", "content-type")
    return {k: v for k, v in headers.items() if k.lower() in keep}


def _check_temperature(value: float) -> float:
    if not 0 <= value <= 2:
        raise ConfigError("temperature must be between 0 and 2")
    return float(value)


def _strip_code_fence(text: str) -> str:
    text = text.strip()
    match = re.fullmatch(r"```(?:json)?\s*(.*?)```", text, re.S)
    return match.group(1).strip() if match else text


def _api_error(status: int, body: Mapping[str, Any]) -> TapewrightError:
    detail = body.get("error") if isinstance(body, Mapping) else None
    if isinstance(detail, dict):
        message = detail.get("message") or jsonlib.dumps(detail)
    else:
        message = detail or jsonlib.dumps(body)[:300]
    hint = None
    if status == 401:
        hint = "Check XAI_API_KEY — it may be missing, revoked, or from another team."
    elif status == 429:
        hint = "Rate limited. Tapewright already backed off; record the test offline instead."
    elif status in {400, 422}:
        hint = "The API rejected the request body. See docs.grok.com for the current schema."
    err = TapewrightError(f"Grok API error {status}: {message}", hint=hint)
    err.code = f"api_{status}"
    return err


def _plan_prompt(problem: str, context: Mapping[str, str], tests: str | None) -> str:
    parts = [f"PROBLEM:\n{problem.strip()}"]
    if tests:
        parts.append(f"FAILING TESTS:\n{tests.strip()[:6000]}")
    if context:
        parts.append("FILES:\n" + _render_context(context))
    return "\n\n".join(parts)


def _fix_prompt(problem: str, plan: Plan, context: Mapping[str, str], tests: str | None) -> str:
    parts = [f"PROBLEM:\n{problem.strip()}", f"PLAN:\n{jsonlib.dumps(plan.to_dict(), indent=2)}"]
    if tests:
        parts.append(f"FAILING TESTS:\n{tests.strip()[:6000]}")
    if context:
        parts.append("FILES:\n" + _render_context(context))
    return "\n\n".join(parts)


def _render_context(context: Mapping[str, str]) -> str:
    chunks = []
    for path, content in context.items():
        chunks.append(f"--- {path}\n{content.rstrip()}\n")
    return "\n".join(chunks)


__all__ = [
    "DEFAULT_MODEL",
    "PLAN_SCHEMA",
    "FixResult",
    "GrokClient",
    "Plan",
    "ToolCall",
    "ask",
    "blocked",
    "client",
    "configure",
    "fake",
    "fix",
    "json",
    "plan",
    "reset",
    "seal",
    "tool_call",
]


# Silence unused-import warnings for re-exports kept for typing ergonomics.
_ = (Interaction, CacheMissError, PatchError, field)
