"""Configuration: where cassettes live, how strict replay is, and how to redact.

All settings have safe defaults and can be supplied as environment variables
(useful for CI) or via :class:`tapewright.Tapewright`.
"""

from __future__ import annotations

import math
import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Literal

if TYPE_CHECKING:  # pragma: no cover - import cycle avoidance
    from .redact import Redactor

from .errors import ConfigError

Mode = Literal["replay", "record", "live", "passthrough", "once"]
MODES: tuple[str, ...] = ("replay", "record", "live", "passthrough", "once")

# The rule set lives in redact.py, next to the code that applies it and the
# validators (Luhn for cards) that keep it from eating timestamps. Re-exported
# here because this is where callers have always looked for it.
from .redact import DEFAULT_REDACTIONS  # noqa: E402

__all__ = [
    "DEFAULT_REDACTIONS",
    "ENV_DIR",
    "ENV_MODE",
    "ENV_RECORD_MISSES",
    "ENV_REDACT",
    "ENV_REDACT_ENTROPY",
    "ENV_REDACT_PII",
    "MODES",
    "Config",
]

ENV_MODE = "TAPEWRIGHT_MODE"
ENV_DIR = "TAPEWRIGHT_DIR"
ENV_RECORD_MISSES = "TAPEWRIGHT_RECORD_MISSES"
ENV_REDACT = "TAPEWRIGHT_REDACT"
ENV_REDACT_ENTROPY = "TAPEWRIGHT_REDACT_ENTROPY"
ENV_REDACT_PII = "TAPEWRIGHT_REDACT_PII"


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    value = raw.strip().lower()
    if value in {"1", "true", "yes", "on"}:
        return True
    if value in {"0", "false", "no", "off"}:
        return False
    raise ConfigError(f"{name} must be a boolean, got {raw!r}")


@dataclass(frozen=True, slots=True)
class Config:
    """Immutable resolved configuration.

    Args:
        dir: Directory holding cassette files.
        mode: One of :data:`MODES`. ``replay`` never touches the network.
        record_misses: In replay mode, fall through to the live API and record
            the fresh interaction into the cassette. Off by default so tests
            can never silently hit a paid API.

            Setting this *does* weaken the "replay never touches the network"
            guarantee, deliberately and for one narrow purpose: growing a
            cassette with new cases without re-recording the whole thing. It is
            an explicit opt-in, it is visible in the config, and a miss that
            falls through is recorded rather than discarded. It is not a
            substitute for ``mode="record"``, which replaces the cassette.
        redactions: Extra regular expressions applied to recorded bodies.
        timeout: Per-request timeout in seconds for live calls.
        max_retries: Retries on transport errors and 429/5xx responses.
    """

    dir: Path = field(default_factory=lambda: Path(".tapewright"))
    mode: str = "replay"
    record_misses: bool = False
    redactions: tuple[str, ...] = ()
    timeout: float = 120.0
    max_retries: int = 3
    redact_pii: bool = True
    redact_entropy: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "dir", Path(self.dir).expanduser())
        if self.mode not in MODES:
            raise ConfigError(f"mode must be one of {MODES}, got {self.mode!r}")
        if not math.isfinite(self.timeout) or self.timeout <= 0:
            # ``nan <= 0`` is false, so a NaN timeout used to pass and then make
            # every deadline comparison false -- a hang rather than a config
            # error. Infinity disables the timeout entirely.
            raise ConfigError("timeout must be a finite, positive number of seconds")
        if self.max_retries < 0:
            raise ConfigError("max_retries must be >= 0")

    @classmethod
    def from_env(
        cls,
        *,
        dir: str | Path | None = None,
        mode: str | None = None,
        record_misses: bool | None = None,
        redactions: tuple[str, ...] = (),
        timeout: float = 120.0,
        max_retries: int = 3,
        redact_pii: bool | None = None,
        redact_entropy: bool | None = None,
    ) -> Config:
        """Build a config from explicit values, falling back to the environment.

        Explicit arguments win over environment variables.
        """
        resolved_mode = mode or os.environ.get(ENV_MODE) or "replay"
        resolved_dir = dir if dir is not None else os.environ.get(ENV_DIR) or ".tapewright"
        if record_misses is None:
            record_misses = _env_bool(ENV_RECORD_MISSES, False)
        extra = tuple(redactions) + tuple(_env_redactions())
        return cls(
            dir=Path(resolved_dir),
            mode=resolved_mode.strip().lower(),
            record_misses=record_misses,
            redactions=extra,
            timeout=timeout,
            max_retries=max_retries,
            redact_pii=_env_bool(ENV_REDACT_PII, True) if redact_pii is None else redact_pii,
            redact_entropy=(
                _env_bool(ENV_REDACT_ENTROPY, False) if redact_entropy is None else redact_entropy
            ),
        )

    def with_mode(self, mode: str) -> Config:
        return Config(
            dir=self.dir,
            mode=mode,
            record_misses=self.record_misses,
            redactions=self.redactions,
            timeout=self.timeout,
            max_retries=self.max_retries,
            redact_pii=self.redact_pii,
            redact_entropy=self.redact_entropy,
        )

    def redaction_patterns(self) -> tuple[str, ...]:
        """Built-in secret patterns plus any user-supplied ones."""
        return DEFAULT_REDACTIONS + self.redactions

    def redactor(self) -> Redactor:
        """One configured :class:`~tapewright.redact.Redactor` for this policy.

        Every path that touches cassette content must obtain its redactor here
        rather than constructing one ad hoc. Three separate builders previously
        disagreed about which flags applied, which is how `scrub` and `lint` came
        to use a different policy from the recorder.
        """
        from .redact import Redactor

        return Redactor(
            self.redaction_patterns(),
            entropy=self.redact_entropy,
            mask_pii=self.redact_pii,
        )


def _env_redactions() -> tuple[str, ...]:
    raw = os.environ.get(ENV_REDACT, "")
    return tuple(part for part in raw.split(";") if part.strip())


def merge_headers(headers: Mapping[str, str] | None) -> dict[str, str]:
    """Lower-case header names and drop volatile ones that break replay keys."""
    if not headers:
        return {}
    volatile = {"content-length", "host", "connection", "user-agent", "accept-encoding"}
    return {k.lower(): v for k, v in headers.items() if k.lower() not in volatile}
