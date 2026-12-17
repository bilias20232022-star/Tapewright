"""tapewright — record once, replay forever: deterministic offline tests for Grok agents.

Quick start::

    import tapewright, grok

    @tapewright.test(check=lambda t: t.calls("lookup_order") == 1, add=True)
    def test_refund_flow():
        grok.fix("the refund flow returns 500 for expired cards")

See <https://github.com/bilias20232022-star/Tapewright> for the full documentation.
"""

from . import grok
from .config import Config
from .core import (
    Cassette,
    Flag,
    Interaction,
    Snapshots,
    Tapewright,
)
from .diff import compare
from .errors import (
    CacheMissError,
    CassetteError,
    CassetteIntegrityError,
    ConfigError,
    DuplicateCallSealError,
    TapewrightError,
    TestFailure,
)
from .grok import blocked, fake, seal, wrap
from .httpx_adapter import HttpxRecorder
from .test import Flag as Assert  # alias kept for symmetry with grok.seal
from .test import fail, load_snapshots, test
from .tools import ToolLedger, ToolReplayError

__all__ = [
    "Assert",
    "CacheMissError",
    "Cassette",
    "CassetteError",
    "CassetteIntegrityError",
    "Config",
    "ConfigError",
    "DuplicateCallSealError",
    "Flag",
    "HttpxRecorder",
    "Interaction",
    "Snapshots",
    "Tapewright",
    "TapewrightError",
    "TestFailure",
    "ToolLedger",
    "ToolReplayError",
    "blocked",
    "compare",
    "fail",
    "fake",
    "grok",
    "load_snapshots",
    "seal",
    "test",
    "wrap",
]

__version__ = "0.2.3"
