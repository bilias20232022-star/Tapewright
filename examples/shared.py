"""Single source of truth for the example workflow's prompt and file list.

Sharing this module is what keeps recording and replay aligned: the prompt is
part of every request fingerprint, so a one-character difference between the two
scripts would (correctly) be detected as drift.
"""

from __future__ import annotations

from pathlib import Path

HERE = Path(__file__).resolve().parent
FIXTURE = HERE / "fixture-repo"

PROBLEM = (
    "GET /charge with an expired card returns HTTP 500 (an unhandled ExpiredCard "
    "exception). It must return HTTP 402 with a JSON body whose `error` field "
    "mentions that the card is expired. tests/test_checkout.py::"
    "test_expired_card_is_a_client_error_not_a_crash captures the expectation."
)

FILES = ["app/api.py", "app/payments.py", "app/models.py", "tests/test_checkout.py"]


def context() -> dict[str, str]:
    """Repository context, read from the pristine fixture."""
    return {name: (FIXTURE / name).read_text(encoding="utf-8") for name in FILES}
