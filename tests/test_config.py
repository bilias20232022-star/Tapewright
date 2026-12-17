"""Configuration precedence, validation, and redaction rules."""

from __future__ import annotations

from pathlib import Path

import pytest

from tapewright.config import DEFAULT_REDACTIONS, ENV_DIR, ENV_MODE, ENV_RECORD_MISSES, Config
from tapewright.errors import ConfigError
from tapewright.redact import Redactor


def test_explicit_values_beat_environment(monkeypatch):
    monkeypatch.setenv(ENV_MODE, "record")
    monkeypatch.setenv(ENV_DIR, "/tmp/from-env")
    config = Config.from_env(mode="replay", dir="/tmp/explicit")
    assert config.mode == "replay"
    assert config.dir == Path("/tmp/explicit")


def test_environment_is_used_when_arguments_are_absent(monkeypatch):
    monkeypatch.setenv(ENV_MODE, "record")
    monkeypatch.setenv(ENV_DIR, "tapes")
    monkeypatch.setenv(ENV_RECORD_MISSES, "yes")
    config = Config.from_env()
    assert (config.mode, config.dir.name, config.record_misses) == ("record", "tapes", True)


def test_defaults_are_safe(monkeypatch):
    for name in (ENV_MODE, ENV_DIR, ENV_RECORD_MISSES):
        monkeypatch.delenv(name, raising=False)
    config = Config.from_env()
    assert config.mode == "replay"
    assert config.record_misses is False


def test_bad_boolean_environment_value(monkeypatch):
    monkeypatch.setenv(ENV_RECORD_MISSES, "sometimes")
    with pytest.raises(ConfigError, match="boolean"):
        Config.from_env()


def test_unknown_mode(monkeypatch):
    monkeypatch.setenv(ENV_MODE, "yolo")
    with pytest.raises(ConfigError, match="mode must be one of"):
        Config.from_env()


def test_extra_redactions_from_environment(monkeypatch):
    monkeypatch.setenv("TAPEWRIGHT_REDACT", r"internal-[0-9]+;project-[a-z]+")
    config = Config.from_env()
    assert any("internal" in pattern for pattern in config.redaction_patterns())


def test_with_mode_keeps_other_settings(monkeypatch):
    config = Config(dir=Path("/tmp/x"), mode="replay", timeout=5)
    other = config.with_mode("record")
    assert other.mode == "record"
    assert other.dir == config.dir and other.timeout == 5


def test_redaction_covers_common_secret_shapes():
    redactor = Redactor(DEFAULT_REDACTIONS)
    for sample in (
        "Authorization: Bearer abcdefghijklmnopqrstuv",
        "xai-abcdefghijklmnopqrstuvwxyz0123uvwxyz0123",
        "sk-abcdefghijklmnopqrstuvwxyz0123",
    ):
        assert "abcdefghijklmnop" not in redactor.text(sample)


def test_redaction_recurses_into_structures():
    redactor = Redactor(DEFAULT_REDACTIONS)
    payload = {
        "headers": [{"Authorization": "Bearer abcdefghijklmnop"}, {"x": 1}],
        "nested": {"api_key": "so-secret", "keep": "fine"},
        "count": 3,
    }
    scrubbed = redactor.value(payload)
    assert scrubbed["headers"][0]["Authorization"] == "[REDACTED]"
    assert scrubbed["nested"]["api_key"] == "[REDACTED]"
    assert scrubbed["nested"]["keep"] == "fine"
    assert scrubbed["count"] == 3


def test_redaction_is_idempotent():
    redactor = Redactor(DEFAULT_REDACTIONS)
    once = redactor.value({"token": "xai-abcdefghijklmnopqrstuvwxyz0123"})
    twice = redactor.value(once)
    assert once == twice
