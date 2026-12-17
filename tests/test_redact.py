"""Redaction: catch the secrets, and do not eat everything else.

These two goals pull against each other. A redactor that masks too little leaks
credentials into a committed cassette; one that masks too much destroys the
recording and teaches people to switch it off, which protects nothing. Every
test below belongs to one of those goals, and the file says which.
"""

from __future__ import annotations

import pytest

from tapewright.config import DEFAULT_REDACTIONS, Config
from tapewright.redact import (
    Finding,
    Redactor,
    _shannon_entropy,
    luhn_valid,
)


@pytest.fixture(autouse=True)
def _key_for_the_credentialed_client(replay_key):
    """This module records through `GrokClient`, which always sends a Bearer token.

    Phase 4.7 made that credential load-bearing, so the cassette needs a replay
    key. Opting in per module keeps the rest of the suite honest about the
    keyless path.
    """


MASK = "[REDACTED]"


@pytest.fixture
def redactor() -> Redactor:
    return Redactor(DEFAULT_REDACTIONS)


# ---------------------------------------------------------------------------
# GOAL 1 — catch real credentials
# ---------------------------------------------------------------------------

SECRETS = [
    ("openai classic", "sk-" + "a" * 48),
    ("openai project", "sk-proj-" + "B8x_" * 10),
    ("openai service account", "sk-svcacct-" + "Q" * 40),
    ("anthropic", "sk-ant-api03-" + "Z" * 40),
    ("xai base62", "xai-" + "a1B2c3D4e5F6g7H8i9J0" + "k1L2m3N4o5P6"),
    ("xai uuid", "xai-550e8400-e29b-41d4-a716-446655440000"),
    ("github pat", "ghp_" + "a" * 36),
    ("github fine-grained", "github_pat_" + "A1_" * 12),
    ("github oauth", "gho_" + "z" * 36),
    ("aws access key", "AKIA" + "ABCDEFGHIJKLMNOP"),
    ("aws temp key", "ASIA" + "ABCDEFGHIJKLMNOP"),
    ("google api key", "AIza" + "B" * 35),
    ("slack bot", "xoxb-" + "1" * 12 + "-" + "2" * 12 + "-" + "X" * 24),
    ("stripe live", "sk_live_" + "a" * 24),
    ("stripe test", "rk_test_" + "b" * 24),
    ("sendgrid", "SG." + "a" * 22 + "." + "b" * 22),
    ("npm", "npm_" + "a" * 36),
    ("huggingface", "hf_" + "a" * 34),
    ("twilio", "SK" + "0" * 32),
    ("mailgun", "key-" + "f" * 32),
    ("bearer header", "Authorization: Bearer " + "c" * 40),
    ("jwt", "eyJhbGciOiJIUzI1NiJ9." + "eyJzdWIiOiIxIn0." + "dQw4w9WgXcQ"),
    ("pem private key", "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----"),
    ("url password", "postgres://admin:hunter2@db.internal/app"),
    ("email", "ada.lovelace@example.com"),
    ("phone us", "+1-415-555-0142"),
    ("phone international", "+212 6 12 34 56 78"),
    ("card visa", "4111 1111 1111 1111"),
    ("card mastercard", "5500 0000 0000 0004"),
    ("iban", "GB82WEST12345698765432"),
    ("ssn", "078-05-1120"),
]


@pytest.mark.parametrize(("label", "secret"), SECRETS, ids=[s[0] for s in SECRETS])
def test_a_real_secret_shape_is_masked(redactor: Redactor, label: str, secret: str) -> None:
    out = redactor.text(secret)
    assert MASK in out, f"{label} was not recognised: {out!r}"


@pytest.mark.parametrize(("label", "secret"), SECRETS, ids=[s[0] for s in SECRETS])
def test_the_secret_body_does_not_survive(redactor: Redactor, label: str, secret: str) -> None:
    """Masking the prefix is not enough — the random part must be gone too."""
    out = redactor.text(secret)
    fingerprint_parts = [p for p in secret.replace("-", " ").split() if len(p) >= 20]
    for part in fingerprint_parts:
        assert part not in out, f"{label} leaked {part!r}"


def test_the_mask_does_not_destroy_the_surrounding_sentence(redactor: Redactor) -> None:
    text = "My key is sk-" + "a" * 48 + " and it expired yesterday."
    out = redactor.text(text)
    assert out.startswith("My key is ")
    assert out.endswith(" and it expired yesterday.")
    assert MASK in out


def test_a_url_keeps_its_scheme_and_host(redactor: Redactor) -> None:
    """`postgres://[REDACTED]@db/app` stays diagnostic; a bare mask does not."""
    out = redactor.text("postgres://admin:hunter2@db.internal/app")
    assert out == "postgres://" + MASK + "@db.internal/app"


# ---------------------------------------------------------------------------
# GOAL 2 — leave everything else alone
# ---------------------------------------------------------------------------

LEGITIMATE = [
    ("iso timestamp", "2026-12-12T09:30:00Z"),
    ("date", "2026-12-12"),
    ("timestamp with space", "2024-01-15 10:30:00"),
    ("price", "$1,299.99"),
    ("order number", "order 12345678"),
    ("version", "0.2.0"),
    ("commit sha", "9f2c8a4d1e7b3a6c5d8e2f1a0b9c8d7e6f5a4b3c"),
    ("uuid", "550e8400-e29b-41d4-a716-446655440000"),
    ("semver range", ">=1.40,<3"),
    ("https url", "https://api.x.ai/v1/responses"),
    ("git ssh remote", "git@github.com:org/repo.git"),
    ("file path", "/usr/local/lib/python3.12/site-packages"),
    ("code", 'result = client.responses.create(model="grok-4.7")'),
    ("json body", '{"model": "grok-4.7", "input": "hello", "store": false}'),
    (
        "base64 image",
        "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8DwHwAFAAH/q842iQAAAABJRU5ErkJggg==",
    ),
    ("sentence", "The customer was charged twice and wants a refund."),
    ("non-ascii", "Zoë — 東京 の 顧客"),
    ("markdown", "# Heading\n\n- item one\n- item two"),
    ("long number", "1234567890123"),
    ("ip address", "192.168.1.100"),
    ("dotted version", "Python 3.12.4"),
    ("sum", "the sum of 3, 4, and 5 is 12"),
    ("git ref", "refs/heads/arena/40c48da3-my-project"),
]


@pytest.mark.parametrize(("label", "text"), LEGITIMATE, ids=[s[0] for s in LEGITIMATE])
def test_legitimate_content_is_untouched(redactor: Redactor, label: str, text: str) -> None:
    assert redactor.text(text) == text, f"{label} was damaged"


def test_a_card_number_is_only_masked_when_luhn_passes(redactor: Redactor) -> None:
    """Otherwise every 16-digit run would vanish, including timestamps."""
    assert redactor.text("4111 1111 1111 1111") == MASK
    assert redactor.text("1234 5678 9012 3456") == "1234 5678 9012 3456"


def test_luhn_validates_known_numbers() -> None:
    assert luhn_valid("4111111111111111")
    assert luhn_valid("5500000000000004")
    assert not luhn_valid("4111111111111112")
    assert not luhn_valid("123")


# ---------------------------------------------------------------------------
# Key-based masking
# ---------------------------------------------------------------------------


def test_a_secret_under_a_known_key_is_masked_whatever_its_shape(redactor: Redactor) -> None:
    """The key is the most reliable signal: it does not depend on the format."""
    payload = {
        "api_key": "a value with no recognisable prefix at all",
        "Authorization": "Basic dXNlcjpwYXNz",
        "nested": {"client_secret": "x", "list": [{"password": "hunter2"}]},
    }
    out = redactor.value(payload)
    assert out["api_key"] == MASK
    assert out["Authorization"] == MASK
    assert out["nested"]["client_secret"] == MASK
    assert out["nested"]["list"][0]["password"] == MASK


def test_ordinary_keys_are_left_alone(redactor: Redactor) -> None:
    payload = {"model": "grok-4.7", "input": "hello", "count": 3, "ok": True, "none": None}
    assert redactor.value(payload) == payload


def test_key_matching_is_case_insensitive(redactor: Redactor) -> None:
    assert redactor.value({"API_KEY": "v"})["API_KEY"] == MASK
    assert redactor.value({"X-Api-Key": "v"})["X-Api-Key"] == MASK


def test_redaction_is_idempotent(redactor: Redactor) -> None:
    once = redactor.text("key sk-" + "a" * 48)
    assert redactor.text(once) == once


def test_redaction_does_not_mutate_the_input(redactor: Redactor) -> None:
    payload = {"api_key": "secret", "nested": {"token": "sk-" + "a" * 48}}
    before = repr(payload)
    redactor.value(payload)
    assert repr(payload) == before


# ---------------------------------------------------------------------------
# PII can be turned off
# ---------------------------------------------------------------------------


def test_pii_masking_can_be_disabled_for_a_local_run() -> None:
    """Some teams keep customer emails out of git but want them readable locally."""
    relaxed = Redactor(DEFAULT_REDACTIONS, mask_pii=False)
    assert relaxed.text("ada@example.com") == "ada@example.com"
    # Credentials are not PII and must still be masked.
    assert MASK in relaxed.text("ghp_" + "a" * 36)


def test_the_default_config_masks_pii() -> None:
    assert Config().redact_pii is True


def test_entropy_is_off_by_default() -> None:
    """It occasionally eats a hash or blob, so it must be opt-in."""
    assert Config().redact_entropy is False


def test_entropy_catches_a_random_key_with_no_prefix() -> None:
    strict = Redactor(DEFAULT_REDACTIONS, entropy=True)
    assert strict.text("Zx8Kq2mNv7Rt4Wp9Lb3Yh6Jf1Gd5Cs0Ae") == MASK


def test_entropy_leaves_a_hex_hash_alone() -> None:
    """A commit sha and a key have similar entropy; only one is a secret."""
    strict = Redactor(DEFAULT_REDACTIONS, entropy=True)
    sha = "9f2c8a4d1e7b3a6c5d8e2f1a0b9c8d7e6f5a4b3c"
    assert strict.text(sha) == sha


def test_entropy_leaves_multiword_prose_alone() -> None:
    strict = Redactor(DEFAULT_REDACTIONS, entropy=True)
    prose = "The customer was charged twice and wants a refund immediately"
    assert strict.text(prose) == prose


def test_shannon_entropy_ranks_a_key_above_prose() -> None:
    assert _shannon_entropy("aaaaaaaa") == 0.0
    assert _shannon_entropy("Zx8Kq2mNv7Rt4Wp9Lb3Yh6Jf") > _shannon_entropy("the customer said")


# ---------------------------------------------------------------------------
# Audit: findings()
# ---------------------------------------------------------------------------


def test_findings_report_what_a_cassette_still_contains(redactor: Redactor) -> None:
    body = {"input": "email ada@example.com", "nested": {"api_key": "anything"}}
    findings = redactor.findings(body)
    assert findings
    assert any("api_key" in f.kind for f in findings)
    # The finding must locate the problem without republishing the secret: a
    # report is often pasted into a public CI log.
    for finding in findings:
        assert "ada@example.com" not in str(finding)
    assert any("ada" not in f.preview for f in findings if "input" in f.kind)


def test_a_finding_preview_does_not_contain_the_secret(redactor: Redactor) -> None:
    secret = "sk-proj-SUPERSECRET1234567890abcdefghij"
    findings = redactor.findings({"input": f"key {secret}"})
    assert findings
    for finding in findings:
        assert "SUPERSECRET" not in str(finding)
        assert secret not in str(finding)


def test_findings_are_empty_for_a_clean_body(redactor: Redactor) -> None:
    assert redactor.findings({"input": "hello", "model": "grok-4.7"}) == []


def test_a_finding_renders_usefully() -> None:
    assert str(Finding("email", "ada@example.com")) == "email: ada@example.com"


def test_sensitive_keys_includes_the_obvious_ones(redactor: Redactor) -> None:
    # Asserted through behaviour, not the constant's spelling: the vocabulary is
    # stored normalised, and a test that reads the storage format would keep
    # passing after the lookup stopped using it.
    for key in ("api_key", "authorization", "password", "secret", "cookie", "apiKey"):
        assert redactor.value({key: "opaque"})[key] == MASK, key


# ---------------------------------------------------------------------------
# The consequence: replay returns redacted text
# ---------------------------------------------------------------------------


def test_a_cassette_does_not_store_the_secret_it_was_recorded_with(tmp_path) -> None:
    """The whole point: what lands on disk is safe to commit."""
    from tapewright import Config
    from tapewright.grok import GrokClient
    from tapewright.transport import FakeTransport, Response

    body = {
        "id": "r1",
        "output": [
            {
                "type": "message",
                "role": "assistant",
                "content": [{"type": "output_text", "text": "your key is sk-" + "a" * 48}],
            }
        ],
    }
    client = GrokClient(
        api_key="k",
        config=Config(dir=tmp_path, mode="record"),
        transport=FakeTransport({"/responses": [Response(200, body, {})]}),
    )
    client.ask("what is my key")
    stored = (tmp_path / "default.tape.json").read_text(encoding="utf-8")
    assert "sk-" + "a" * 48 not in stored
    assert MASK in stored


def test_replay_returns_the_redacted_text_not_the_original(tmp_path) -> None:
    """Documented consequence, asserted so it is a decision and not a surprise.

    The cassette holds the masked text, so a replay sees the mask. A test that
    asserts on the raw secret would pass while recording and fail on replay —
    which is honest, but must be known up front.
    """
    from tapewright import Config
    from tapewright.grok import GrokClient
    from tapewright.transport import FakeTransport, Response

    body = {
        "id": "r1",
        "output": [
            {
                "type": "message",
                "role": "assistant",
                "content": [{"type": "output_text", "text": "contact ada@example.com"}],
            }
        ],
    }
    record = GrokClient(
        api_key="k",
        config=Config(dir=tmp_path, mode="record"),
        transport=FakeTransport({"/responses": [Response(200, body, {})]}),
    )
    assert record.ask("who") == "contact ada@example.com"

    replay = GrokClient(
        api_key="k", config=Config(dir=tmp_path, mode="replay"), transport=FakeTransport({})
    )
    assert replay.ask("who") == "contact " + MASK


def test_pii_can_be_kept_readable_when_that_is_a_deliberate_choice(tmp_path) -> None:
    from tapewright import Config
    from tapewright.grok import GrokClient
    from tapewright.transport import FakeTransport, Response

    body = {
        "id": "r1",
        "output": [
            {
                "type": "message",
                "role": "assistant",
                "content": [{"type": "output_text", "text": "contact ada@example.com"}],
            }
        ],
    }
    record = GrokClient(
        api_key="k",
        config=Config(dir=tmp_path, mode="record", redact_pii=False),
        transport=FakeTransport({"/responses": [Response(200, body, {})]}),
    )
    assert record.ask("who") == "contact ada@example.com"
    replay = GrokClient(
        api_key="k",
        config=Config(dir=tmp_path, mode="replay", redact_pii=False),
        transport=FakeTransport({}),
    )
    assert replay.ask("who") == "contact ada@example.com"


# ---------------------------------------------------------------------------
# Configuration plumbing
# ---------------------------------------------------------------------------


def test_entropy_is_enabled_by_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TAPEWRIGHT_REDACT_ENTROPY", "1")
    assert Config.from_env().redact_entropy is True


def test_pii_can_be_disabled_by_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TAPEWRIGHT_REDACT_PII", "0")
    assert Config.from_env().redact_pii is False


def test_a_bad_boolean_in_the_environment_is_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    from tapewright import ConfigError

    monkeypatch.setenv("TAPEWRIGHT_REDACT_ENTROPY", "maybe")
    with pytest.raises(ConfigError, match="must be a boolean"):
        Config.from_env()


def test_with_mode_preserves_the_redaction_settings() -> None:
    config = Config(mode="record", redact_pii=False, redact_entropy=True)
    replay = config.with_mode("replay")
    assert replay.redact_pii is False
    assert replay.redact_entropy is True


# ---------------------------------------------------------------------------
# Adversarial redaction (independent review of 0.2.1)
# ---------------------------------------------------------------------------
#
# The structural layer masks a value because of the *key* it sits under, so the
# key vocabulary is the whole security boundary for unrecognisable secrets. The
# camelCase and hyphenated spellings of the same credential were not covered, and
# `key.lower()` cannot see them: `"secretKey".lower()` is `"secretkey"`.


@pytest.mark.parametrize(
    "key",
    [
        "token",
        "api-key",
        "x-api-key",
        "auth",
        "x-auth-token",
        "bearer_token",
        "access_token",
        "secretKey",
        "secret_key",
        "apiSecret",
        "clientSecret",
        "accessKey",
        "privateKey",
        "mac_key",
    ],
)
def test_a_credential_key_is_masked_however_it_is_spelled(redactor: Redactor, key: str) -> None:
    """A vendor that spells the key `apiSecret` must not defeat the policy."""
    value = "not-shaped-like-any-pattern-on-purpose"
    assert redactor.value({key: value})[key] == "[REDACTED]"


def test_camel_case_keys_are_masked_at_any_depth(redactor: Redactor) -> None:
    body = {"request": {"headers": {"x-auth-token": "opaque-value"}}}
    masked = redactor.value(body)
    assert masked["request"]["headers"]["x-auth-token"] == "[REDACTED]"


def test_an_ordinary_key_is_left_alone(redactor: Redactor) -> None:
    """The vocabulary must not grow until it eats real content."""
    body = {"model": "grok-4.7", "max_output_tokens": 512, "token_count": 9, "keyword": "x"}
    assert redactor.value(body) == body


# ---------------------------------------------------------------------------
# A redaction marker is not a licence to stop looking
# ---------------------------------------------------------------------------


def test_a_marker_does_not_hide_another_secret_behind_it(redactor: Redactor) -> None:
    """`scrub` substitutes per match, so a marker plus a second secret survives.

    Treating "the string contains [REDACTED]" as "already clean" made `lint`
    silently accept a value that scrub had just proven still held a live token.
    """
    value = "[REDACTED] and also ghp_" + "B" * 36
    assert redactor.findings({"note": value}), "the second credential is still there"


def test_an_exact_marker_is_still_not_a_finding(redactor: Redactor) -> None:
    """The convergence property must hold: scrub, then lint, must pass."""
    assert redactor.findings({"api_key": "[REDACTED]", "note": "[REDACTED]"}) == []


def test_a_fully_masked_structure_is_not_a_finding(redactor: Redactor) -> None:
    assert redactor.findings({"headers": {"authorization": "[REDACTED]"}}) == []


def test_the_key_vocabulary_does_not_eat_response_fields(redactor: Redactor) -> None:
    """A realistic Grok response must survive redaction byte for byte.

    Widening the key vocabulary is only safe if it stays off ordinary payload
    fields; a policy that mangles real data gets switched off.
    """
    body = {
        "model": "grok-4.7",
        "store": False,
        "temperature": 0.2,
        "max_output_tokens": 512,
        "usage": {"input_tokens": 12, "output_tokens": 8, "total_tokens": 20},
        "output": [
            {
                "type": "message",
                "role": "assistant",
                "content": [{"type": "output_text", "text": "hello"}],
            }
        ],
    }
    assert redactor.value(body) == body
