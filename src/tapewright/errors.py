"""Exception hierarchy.

Every error raised by tapewright derives from :class:`TapewrightError`, so an
application can catch the whole family in one place without touching
``Exception``. Errors that a test is expected to assert on also carry a stable
``code`` string.
"""

from __future__ import annotations


class TapewrightError(Exception):
    """Base class for every tapewright error."""

    code = "tapewright_error"

    def __init__(self, message: str, *, hint: str | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.hint = hint

    def __str__(self) -> str:  # pragma: no cover - trivial
        if self.hint:
            return f"{self.message}\n  hint: {self.hint}"
        return self.message


class ConfigError(TapewrightError):
    """Invalid or conflicting configuration."""

    code = "config_error"


class CassetteError(TapewrightError):
    """A cassette file exists but cannot be used."""

    code = "cassette_error"


class CassetteIntegrityError(CassetteError):
    """A cassette's checksum does not match its contents."""

    code = "cassette_integrity_error"


class CacheMissError(TapewrightError):
    """A live request was made in replay mode with no matching recording.

    Indicates the agent changed behaviour: it asked for something the
    recording never saw.
    """

    code = "cache_miss"

    def __init__(self, cache_key: str, *, request_preview: str = "") -> None:
        hint = (
            "The agent made a request that was never recorded. Re-record with "
            "TAPEWRIGHT_MODE=record (or --record) after confirming the new "
            "behaviour is intended."
        )
        detail = f"no recorded interaction matches cache key {cache_key[:16]}"
        # ``request_preview`` must be a *description*, never request content. It
        # used to carry up to 240 characters of raw JSON in which only the
        # ``authorization`` header was redacted, so a credential in a URL query
        # string was printed in full to stderr. Callers now pass a marker such as
        # "(step 2 of 5)"; the parameter is kept for compatibility.
        if request_preview:
            detail += f"\n  {request_preview}"
        super().__init__(detail, hint=hint)
        self.cache_key = cache_key


class ReplayKeyRequiredError(CacheMissError):
    """Replay matched a cassette whose cache key hides a sensitive value.

    Two requests that differ only in a credential produce the same unkeyed cache
    key, so serving the interaction would return a response recorded for a
    *different* request and report success. This is raised instead — before any
    interaction is served — when the tape was recorded unkeyed and the request
    being replayed actually differs in a value redaction removed.

    A ``CacheMissError`` subclass so existing ``except CacheMissError`` handlers
    keep working (they treat it as "no usable recording", which is the safe
    reading). The message explains how to fix it and never contains the secret.
    """

    code = "replay_key_required"

    def __init__(self, cache_key: str) -> None:
        TapewrightError.__init__(
            self,
            "this cassette was recorded without a replay key, and the request "
            "being replayed differs from the recording only in a value that "
            "redaction removed — serving it could return the wrong response",
            hint=(
                "Set TAPEWRIGHT_REPLAY_KEY (a team-shared secret, the same one used "
                "when recording) so cache keys are computed over the unredacted "
                "request, then re-record the cassette. Without a key, redacted "
                "values are indistinguishable and replay cannot be made correct. "
                "`tapewright lint` names every affected cassette."
            ),
        )
        self.cache_key = cache_key


class LegacyCassetteAmbiguousError(ReplayKeyRequiredError):
    """A legacy interaction is refused because its own key is not trustworthy.

    Phase 4.9 (F-48-03). ``sensitive_key_unkeyed`` records that an interaction's
    cache key was computed **without** a replay key over a request whose
    credential redaction had replaced. The original credential is not in the
    file, so the keyed fingerprint that *would* have distinguished it can never
    be recomputed — not now, and not by setting a replay key.

    The previous guard refused this only while ``TAPEWRIGHT_REPLAY_KEY`` was
    unset, which treated "a key exists in the environment" as proof that an old
    unkeyed fingerprint had been keyed. It had not. The refusal is now
    unconditional, and this class exists so the diagnostic can say *why* the
    usual "set a key" remedy does not apply.

    A :class:`ReplayKeyRequiredError` subclass, and therefore a
    ``CacheMissError``, so every existing ``except`` clause keeps working and
    treats it as "no usable recording" — the safe reading.
    """

    code = "legacy_cassette_ambiguous"

    def __init__(self, cache_key: str) -> None:
        TapewrightError.__init__(
            self,
            "this interaction was recorded without a replay key while carrying a "
            "credential that redaction removed, so its cache key cannot distinguish "
            "it from a different credential — it will not be served",
            hint=(
                "Setting TAPEWRIGHT_REPLAY_KEY does not repair this: the credential "
                "the key would have covered was destroyed at record time, so the "
                "keyed fingerprint cannot be recomputed from the file. Re-record the "
                "cassette with the key set, which is the only correct migration. "
                "`tapewright lint` names every affected cassette."
            ),
        )
        self.cache_key = cache_key


class TestFailure(TapewrightError):
    """A tapewright assertion failed inside a decorated test.

    A plain exception rather than a pytest-specific one, so the same decorator
    works under pytest, unittest, or a bare script.
    """

    code = "test_failure"


class DuplicateCallSealError(TapewrightError):
    """Replay attempted a call that is not part of the sealed interaction set.

    Raised by :func:`tapewright.grok.seal`. The recording call graph is frozen;
    extra calls mean the code under test took a path it did not take when the
    cassette was recorded.
    """

    code = "duplicate_call"


class StaleLedgerError(TapewrightError):
    """A ``ToolLedger`` handle was used after its tape changed mode.

    Ledgers cache their mode and their cursor, and a mode switch invalidates
    both. Left unchecked, a handle obtained during recording and used after
    ``set_mode("replay")`` executed the *live* tool while the tape reported
    replay — a real side effect (an email, a charge, a file write) during a run
    that promised not to make any.

    The failure is raised instead of being papered over: silently switching the
    old handle to the new mode would move its cursor to somewhere the caller
    never expected and serve answers from the wrong position.
    """

    code = "stale_ledger"

    def __init__(self, acquired_epoch: int, current_epoch: int) -> None:
        super().__init__(
            "this ToolLedger was obtained before the tape changed mode "
            f"(ledger epoch {acquired_epoch}, tape epoch {current_epoch}); "
            "its mode and cursor are stale",
            hint=(
                "Call tape.ledger() again after set_mode() to get a handle that "
                "matches the current mode. A ledger obtained during recording must "
                "not be used to replay."
            ),
        )


class AmbiguousRequestError(TapewrightError):
    """A request may have been processed remotely, so it was not retried.

    Raised when the connection broke *after* the request could have reached the
    server: a read timeout, a reset mid-response, a truncated body. The outcome
    is unknown — the model may have run and been billed — so retrying blindly is
    how a client turns one paid call into four.

    This is deliberately distinct from ``CacheMissError`` (nothing was asked) and
    from a plain ``ApiError`` (the server answered). Retry it yourself only if a
    duplicate generation is acceptable, or set ``TAPEWRIGHT_RETRY_UNCERTAIN=1``
    (``retry_uncertain=True`` when constructing ``HttpTransport`` directly).
    """

    code = "ambiguous_request"

    def __init__(
        self,
        path: str,
        attempts: int,
        cause: BaseException | None,
        *,
        status: int | None = None,
    ) -> None:
        super().__init__(
            f"POST {path} failed in a way that may have been processed remotely "
            f"(after {attempts} attempt(s)): {cause}"
            + (f" [HTTP {status}]" if status is not None else ""),
            hint=(
                "The request was NOT retried, because it may already have run and been "
                "billed. xAI does not currently document an idempotency-key mechanism, "
                "so a retry cannot be made safe server-side. Switch to "
                "TAPEWRIGHT_MODE=record to capture whatever happened, or set "
                "TAPEWRIGHT_RETRY_UNCERTAIN=1 if duplicate generations are acceptable."
            ),
        )
        self.path = path
        self.attempts = attempts
        self.status = status


class LedgerTransitionTimeout(TapewrightError):
    """A mode change could not complete because tool calls never finished.

    ``ToolLedger.begin_transition`` refuses to proceed rather than flipping the
    mode while a live tool body is still running: that is precisely the race
    F11 exists to close. A timeout here means a tool body is stuck (or a lease
    leaked through a bug), and the safe outcome is a loud failure that names it
    rather than a tape that silently changes mode underneath a live side effect.
    """

    code = "ledger_transition_timeout"

    def __init__(self, timeout: float) -> None:
        super().__init__(
            f"a mode change could not complete: live tool calls were still running "
            f"after {timeout:g}s",
            hint=(
                "A tool call that never returns holds an admission lease. Check for a "
                "blocking tool body or a missing release, then retry the mode change. "
                "The mode was NOT changed while a live call was in flight."
            ),
        )
        self.timeout = timeout
