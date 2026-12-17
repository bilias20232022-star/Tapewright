"""Shared fixtures. Everything here is offline: no network, no API key."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from tapewright import grok
from tapewright.config import Config
from tapewright.transport import FakeTransport, Response


def message(text: str) -> dict[str, Any]:
    """A Responses-API payload carrying assistant text."""
    return {
        "id": "resp_test",
        "object": "response",
        "model": "grok-4.7",
        "status": "completed",
        "output": [
            {
                "type": "message",
                "id": "msg_test",
                "role": "assistant",
                "content": [{"type": "output_text", "text": text, "annotations": []}],
            }
        ],
    }


def function_call(name: str, args: dict[str, Any], call_id: str = "call_1") -> dict[str, Any]:
    return {
        "id": "resp_tool",
        "object": "response",
        "model": "grok-4.7",
        "output": [
            {
                "type": "function_call",
                "id": "fc_1",
                "call_id": call_id,
                "name": name,
                "arguments": json.dumps(args),
            }
        ],
    }


PLAN = {
    "summary": "Expired cards must be rejected with a validation error instead of a 500.",
    "steps": [
        {"file": "app/payments.py", "intent": "Check expiry before charging."},
        {"file": "app/models.py", "intent": "Add an ExpiredCard error type."},
    ],
    "risk": "low",
}

PATCH = """--- a/app/payments.py
+++ b/app/payments.py
@@ -1,4 +1,8 @@
 from app.models import Card, ChargeResult
 
 def charge(card, amount):
-    return ChargeResult(ok=True, amount=amount)
+    if card.is_expired():
+        from app.models import ExpiredCard
+
+        raise ExpiredCard(card.last4)
+    return ChargeResult(ok=True, amount=amount)
"""


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    """A tiny repository shaped like the fixture used by the docs and examples."""
    root = tmp_path / "shop"
    (root / "app").mkdir(parents=True)
    (root / "app" / "payments.py").write_text(
        "from app.models import Card, ChargeResult\n"
        "\n"
        "def charge(card, amount):\n"
        "    return ChargeResult(ok=True, amount=amount)\n",
        encoding="utf-8",
    )
    (root / "app" / "models.py").write_text(
        "from dataclasses import dataclass\n"
        "\n"
        "@dataclass\n"
        "class Card:\n"
        "    last4: str\n"
        "    exp_month: int\n"
        "    exp_year: int\n"
        "\n"
        "    def is_expired(self):\n"
        "        return self.exp_year < 2026\n"
        "\n"
        "@dataclass\n"
        "class ChargeResult:\n"
        "    ok: bool\n"
        "    amount: int\n"
        "\n"
        "class ExpiredCard(Exception):\n"
        '    """Raised when a card has expired."""\n',
        encoding="utf-8",
    )
    return root


@pytest.fixture
def replay_config(tmp_path: Path) -> Config:
    return Config(dir=tmp_path / "tapes", mode="replay")


@pytest.fixture
def record_config(tmp_path: Path) -> Config:
    return Config(dir=tmp_path / "tapes", mode="record")


@pytest.fixture
def transport() -> FakeTransport:
    """Plan then patch: the two calls a grok.fix() makes."""
    return FakeTransport(
        {
            "/responses": [
                Response(status=200, body=message(json.dumps(PLAN)), headers={}),
                Response(status=200, body=message(PATCH), headers={}),
            ]
        }
    )


@pytest.fixture(autouse=True)
def _reset_default_client():
    grok.reset()
    yield
    grok.reset()


@pytest.fixture
def live_key(monkeypatch):
    """A throwaway key so record-mode code paths can run without real creds."""
    monkeypatch.setenv("XAI_API_KEY", "test-only-not-a-real-key")


#: The replay key used by fixtures that drive a credential-bearing client.
#:
#: Phase 4.7 made a credential header load-bearing: `GrokClient` always sends
#: `Authorization: Bearer <api_key>`, so a cassette it writes can no longer be
#: keyed without a replay key. That is the intended contract, not a test
#: inconvenience -- the key is what makes two API keys distinguishable -- so the
#: shared grok fixture supplies one rather than the suite weakening the rule.
TEST_REPLAY_KEY = "tapewright-test-replay-key-0123456789abcdef"


@pytest.fixture
def replay_key(monkeypatch: pytest.MonkeyPatch) -> str:
    """A replay key for tests that record through a credentialed client."""
    monkeypatch.setenv("TAPEWRIGHT_REPLAY_KEY", TEST_REPLAY_KEY)
    return TEST_REPLAY_KEY


def credentialed_module_key(monkeypatch: pytest.MonkeyPatch) -> None:
    """Module-level helper: the key a credentialed client needs to record.

    ``GrokClient`` always sends ``Authorization: Bearer <api_key>``, so a cassette
    it writes is keyed by the credential. Modules that drive it opt in through
    this helper rather than the whole suite receiving a key it would then never
    test the absence of.
    """
    monkeypatch.setenv("TAPEWRIGHT_REPLAY_KEY", TEST_REPLAY_KEY)
