"""F-06: userinfo redaction is linear, and still catches every credential.

The audit measured the regression this file pins down. The regular expression
``(\\w[\\w+.-]*://)[^:/?#\\s]+:[^@/?#\\s]+@`` retried its greedy ``[\\w+.-]*`` at
every start position, so a string that contained no ``://`` cost O(n²):

    16 KB of word characters    ~0.9 s
    32 KB                       ~3.6 s
    64 KB                       ~14 s

Recorded content is untrusted -- a cassette, a tool result or a model reply can
carry a 64 KB blob -- and the redactor runs on every record, load, ``lint`` and
``scrub``, so this was a denial-of-service vector, not a curiosity.

Two kinds of test are here, and they answer different questions:

* **Behavioural parity** (fast, in-process): every shape the old regex masked is
  still masked, and the cases it got wrong in the *unsafe* direction (an empty
  username or password left the secret in place) are now covered too.
* **Complexity** (subprocess with a wall-clock timeout): the scaling is measured
  at several sizes and the growth ratio is asserted. A timing threshold inside
  the test process would be machine-specific and flaky; a hard timeout on a child
  process plus a ratio check is reproducible and fails loudly if the quadratic
  behaviour returns.

The measurement is deliberately not a microbenchmark: ``_measure_sizes`` prints
what it saw so a failure can be diagnosed from the log, and the thresholds are
generous multiples of the observed linear cost.
"""

from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path

import pytest

from tapewright.config import DEFAULT_REDACTIONS, Config
from tapewright.redact import Redactor, _redact_userinfo_in_urls

MASK = "[REDACTED]"
SECRET = "hunter2-Zx9Qw8Er7Ty6Ui5Op4Qm3"


@pytest.fixture(scope="module")
def redactor() -> Redactor:
    return Config().redactor()


# ---------------------------------------------------------------------------
# Behaviour: credentials are still found, across every carrier
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "secret"),
    [
        (f"https://user:{SECRET}@h.test/p", SECRET),
        (f"https://user:{SECRET}@h.test", SECRET),
        (f"postgresql://admin:{SECRET}@db.internal:5432/app", SECRET),
        (f"redis://:{SECRET}@cache:6379/0", SECRET),
        (f"https://user:{SECRET}:more@h.test", SECRET),
        (f"git+ssh://git:{SECRET}@github.com/o/r.git", SECRET),
        (f"HTTPS://User:{SECRET}@Host", SECRET),
        (f"_://u:{SECRET}@h", SECRET),
        (f"scheme.name+1://u:{SECRET}@h/x", SECRET),
        (f"see above\nhttps://u:{SECRET}@h\nand below", SECRET),
        (f"a https://u:{SECRET}@h b https://x:{SECRET}@z c", SECRET),
        (f"https://u:{SECRET}@[2001:db8::1]:8080/", SECRET),
    ],
)
def test_userinfo_is_masked_in_every_url_shape(redactor: Redactor, text: str, secret: str) -> None:
    assert secret not in redactor.text(text)
    assert MASK in redactor.text(text)


def test_the_whole_userinfo_is_masked_and_the_at_is_kept() -> None:
    """Exact output shape: the credential is replaced, the URL structure survives."""
    assert _redact_userinfo_in_urls("https://user:pw@h.test/p") == f"https://{MASK}@h.test/p"


@pytest.mark.parametrize(
    "text",
    [
        "https://h.test/p",
        "https://h.test/p?user=u&pw=p",
        "no url at all, just text",
        "a ratio 3:4@60dpi is not a credential",
        "12:30@lunch tomorrow",
        "https://@h.test",
        "git@github.com:org/repo.git",
        "https://h.test/a/b/c?x=1&y=2",
        "",
    ],
)
def test_ordinary_text_is_unchanged(redactor: Redactor, text: str) -> None:
    assert redactor.text(text) == text


def test_userinfo_without_a_scheme_is_left_to_the_generic_rules() -> None:
    """A scanner for URLs must not treat bare ``user:pw@host`` as one.

    The generic credential patterns still mask the password there (they did
    before this change too), so the assertion is about the shape the *URL*
    layer produces: no ``scheme://`` is invented and the username survives.
    """
    out = _redact_userinfo_in_urls("user:pw@h.test")
    assert out == "user:pw@h.test"


def test_double_masking_a_masked_url_is_stable() -> None:
    once = _redact_userinfo_in_urls(f"https://user:{SECRET}@h/p")
    assert _redact_userinfo_in_urls(once) == once


# ---------------------------------------------------------------------------
# Behaviour: the long inputs the regression was measured on
# ---------------------------------------------------------------------------


def test_a_long_word_character_run_is_not_a_url(redactor: Redactor) -> None:
    text = "X" * 32_000
    assert redactor.text(text) == text


def test_a_credential_after_a_long_run_is_still_found(redactor: Redactor) -> None:
    """The fast path must not turn into a blind spot."""
    text = "X" * 16_000 + f" https://u:{SECRET}@h.test/x"
    out = redactor.text(text)
    assert SECRET not in out
    assert out.startswith("X" * 16_000)


def test_a_long_hex_dump_keeps_its_content(redactor: Redactor) -> None:
    text = "deadbeef" * 4_000
    assert redactor.text(text) == text


def test_many_urls_in_one_document_are_all_masked(redactor: Redactor) -> None:
    document = " ".join(f"https://u{i}:{SECRET}-{i}@h{i}.test/p?a={i}" for i in range(200))
    out = redactor.text(document)
    assert SECRET not in out
    assert out.count(MASK) >= 200


def test_a_json_document_is_masked_field_by_field(redactor: Redactor) -> None:
    payload = {
        "endpoint": f"https://svc:{SECRET}@api.test/v1",
        "nested": {"url": f"https://u:{SECRET}@x.test"},
        "long": "A" * 8_000,
    }
    out = redactor.value(payload)
    assert isinstance(out, dict)
    assert SECRET not in json.dumps(out)


# ---------------------------------------------------------------------------
# Complexity: measured in a child process, with a hard timeout and ratio check
# ---------------------------------------------------------------------------

_MEASURE = r"""
import json, sys, time
from tapewright.config import Config
r = Config().redactor()
sizes = [int(x) for x in sys.argv[1:]]
result = {}
for n in sizes:
    for label, text in (
        ("X", "X" * n),
        ("hex", ("deadbeef" * (n // 8 + 1))[:n]),
        ("uuid", (("550e8400-e29b-41d4-a716-446655440000 ")
                  * (n // 37 + 1))[:n]),
        ("urls", (("https://u:pw@h.test/p?api_key=k ")
                  * (n // 33 + 1))[:n]),
    ):
        # Best-of-three: a scheduling hiccup on a shared runner inflates one
        # wall-clock sample without saying anything about the algorithm, and the
        # smallest size measures in single-digit milliseconds. The minimum of
        # repeated samples estimates the uncontended cost; a quadratic
        # regression raises the floor of every sample, so the ratio check below
        # loses no detection power. (A contended macOS arm64 runner once took
        # 38.4x for an 8x input purely from scheduling noise.)
        best = None
        for _ in range(3):
            start = time.perf_counter()
            r.text(text)
            took = time.perf_counter() - start
            if best is None or took < best:
                best = took
        result[f"{label}:{n}"] = best
print(json.dumps(result))
"""


def _measure(sizes: list[int], timeout: float = 120.0) -> dict[str, float]:
    """Run the measurement in a child process so a hang cannot hang the suite."""
    completed = subprocess.run(
        [sys.executable, "-c", _MEASURE, *map(str, sizes)],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=True,
    )
    return {key: float(value) for key, value in json.loads(completed.stdout).items()}


def test_processing_time_scales_linearly_not_quadratically() -> None:
    """Doubling the input must roughly double the time, never quadruple it.

    Before the fix the 8 KB -> 32 KB step (a 4x input) cost about 16x the time.
    A linear scanner costs about 4x. The assertion allows 3x headroom for noise,
    which still fails decisively on quadratic behaviour, and the absolute
    timeout catches a hang that a ratio comparison could miss.
    """
    sizes = [8_000, 16_000, 32_000, 64_000]
    timings = _measure(sizes)
    print("\nmeasured (seconds):", json.dumps({k: round(v, 4) for k, v in timings.items()}))

    for label in ("X", "hex", "uuid"):
        small, large = timings[f"{label}:8000"], timings[f"{label}:64000"]
        ratio = large / max(small, 1e-6)
        # 8x the input. Linear ~8x; quadratic ~64x. 24x leaves room for a noisy
        # runner while still rejecting the quadratic shape outright.
        assert ratio < 24, (
            f"{label}: 8x the input cost {ratio:.1f}x the time "
            f"({small:.4f}s -> {large:.4f}s); that is super-linear"
        )
        assert large < 1.0, f"{label}: 64 KB took {large:.3f}s; too slow to call linear"


def test_a_hostile_cassette_cannot_stall_a_load() -> None:
    """200 KB of the input that used to cost ~2 minutes is now a fraction of a second."""
    timings = _measure([200_000], timeout=60.0)
    print("\n200 KB:", {k: round(v, 4) for k, v in timings.items()})
    assert timings["X:200000"] < 2.0, "a 200 KB token run must not stall redaction"
    assert timings["hex:200000"] < 2.0


def test_the_scanner_never_rescans_the_document() -> None:
    """A deterministic complement to the timing test: count the work, not the clock.

    ``str.find`` must always be called with a search position at or after the
    previous candidate, so the scanner cannot revisit a prefix. A ``str``
    subclass observes the calls -- ``str.find`` itself cannot be monkeypatched
    because ``str`` is immutable. This is the algorithmic property; the timing
    test above only observes its consequence.
    """
    calls: list[int] = []

    class Watched(str):
        def find(self, sub: str, *args: object) -> int:
            if sub == "://":
                calls.append(int(args[0]) if args else 0)  # type: ignore[arg-type]
            return str.find(self, sub, *args)

    text = Watched("no scheme here " * 5_000 + "https://u:pw@h/p")
    _redact_userinfo_in_urls(text)
    assert calls, "the scanner must look for schemes"
    assert calls == sorted(calls), f"candidate positions went backwards: {calls[:20]}"
    assert len(calls) == len(set(calls)), "the same position was searched twice"


def test_a_credential_is_masked_even_in_a_very_large_document() -> None:
    """A fast path keyed on length would be a blind spot, not an optimisation.

    The longest input here is well past any plausible "short string" branch, so
    skipping work above a size threshold fails this test.
    """
    for size in (5_000, 64_000, 256_000):
        text = "Z" * size + f" https://svc:{SECRET}@api.test/v1"
        assert SECRET not in _redact_userinfo_in_urls(text), size
        rendered = _redact_userinfo_in_urls(text)
        assert SECRET not in rendered
        assert rendered.startswith("Z" * size)


def test_every_userinfo_url_in_a_long_document_is_redacted() -> None:
    """Interleaved valid URLs and junk: none may be skipped by the scan."""
    parts: list[str] = []
    for index in range(500):
        parts.append(f"https://u{index}:{SECRET}@h{index}.test/p")
        parts.append("Z" * 200)
    text = " ".join(parts)
    out = _redact_userinfo_in_urls(text)
    assert SECRET not in out
    assert out.count(MASK) == 500


def test_a_huge_input_with_many_schemes_is_linear() -> None:
    """Many candidates must not multiply: 4 KB of ``://`` repeats over 64 KB."""
    text = "x:// " * 16_000
    start = time.perf_counter()
    _redact_userinfo_in_urls(text)
    assert time.perf_counter() - start < 1.0


def test_the_redactor_still_reports_findings_without_masking_them() -> None:
    """``findings`` is the audit path and must stay exact for userinfo URLs."""
    redactor = Redactor(DEFAULT_REDACTIONS)
    findings = redactor.findings({"url": f"https://u:{SECRET}@h.test/p?api_key=k"})
    assert findings, "a credential-bearing URL must be reported"
    assert SECRET not in " ".join(str(finding) for finding in findings)


def test_config_default_rules_still_include_the_url_layer() -> None:
    """The scanner is unconditional; importing a config must not disable it."""
    redactor = Config().redactor()
    assert SECRET not in redactor.text(f"https://u:{SECRET}@h/p")
    assert Path(__file__).exists()


# ---------------------------------------------------------------------------
# Paths a well-formed URL never reaches, but a malformed one does
# ---------------------------------------------------------------------------


def test_a_scheme_that_ends_the_string_is_not_a_credential() -> None:
    assert _redact_userinfo_in_urls("see https://") == "see https://"
    assert _redact_userinfo_in_urls("https://") == "https://"


def test_a_password_with_a_colon_is_masked_whole() -> None:
    text = f"ftp://user:{SECRET}:suffix@h/x"
    out = _redact_userinfo_in_urls(text)
    assert SECRET not in out
    assert "suffix" not in out
