"""URL userinfo: canonical form, keying, and agreement with the HTTP client.

F-48-01 was not "userinfo is missing from the key" in the abstract; it was that
the *effective credential* a userinfo URL authenticates with never reached the
keyed HMAC. Fixing it correctly means agreeing with what the HTTP client actually
puts on the wire, so the central test here compares
:func:`tapewright.identity.canonical_userinfo_credential` against the bytes
``httpx`` really sends -- not against a rule this library invented.

The parsing cases in §4 of the Phase 4.9 brief are covered below: bare usernames,
empty username, empty password, colons in the password, percent-encoding,
Unicode, multiple ``@``, malformed escapes, and IPv4/IPv6 authorities.
"""

from __future__ import annotations

import base64

import httpx
import pytest

from tapewright.core import request_key
from tapewright.identity import (
    canonical_userinfo_credential,
    request_identity,
)

KEY = b"phase-4.9-canonicalisation-key-0123456789"


class _Wire:
    """Capture the Authorization header httpx would put on the wire."""

    def authorization(self, url: str, headers: dict[str, str] | None = None) -> bytes | None:
        captured: dict[str, str | None] = {}

        class Transport(httpx.BaseTransport):
            def handle_request(self, request: httpx.Request) -> httpx.Response:
                captured["authorization"] = request.headers.get("authorization")
                return httpx.Response(200, json={})

            def close(self) -> None:  # pragma: no cover - nothing to release
                pass

        with httpx.Client(transport=Transport()) as client:
            client.post(url, json={}, headers=headers or {})
        value = captured.get("authorization")
        if not value or not value.startswith("Basic "):
            return None
        return base64.b64decode(value[6:])


def _ours(url: str) -> bytes | None:
    return request_identity(method="POST", url=url, headers=[], body=None).credential_userinfo


#: ``(label, url)`` pairs that must be canonicalised to exactly what httpx sends.
WIRE_CASES: tuple[tuple[str, str], ...] = (
    ("plain", "http://alice:alicepw@h.test/x"),
    ("username only", "http://alice@h.test/x"),
    ("empty password", "http://alice:@h.test/x"),
    ("empty username", "http://:pw@h.test/x"),
    ("colon in password", "http://alice:pa:ss@h.test/x"),
    ("percent-encoded username", "http://ali%63e@h.test/x"),
    ("percent-encoded colon", "http://alice:a%3Ab@h.test/x"),
    ("unicode", "http://se\u00f1or:contrase\u00f1a@h.test/x"),
    ("percent-encoded unicode", "http://se%C3%B1or:contrase%C3%B1a@h.test/x"),
    ("encoded space", "http://alice:a%20b@h.test/x"),
    ("encoded slash", "http://alice:a%2Fb@h.test/x"),
    ("encoded at", "http://alice:pw%40sub@h.test/x"),
    ("multiple at signs", "http://alice:pw@sub@h.test/x"),
    ("ipv4 authority", "http://alice:alicepw@127.0.0.1:8080/x"),
    ("ipv6 authority", "http://alice:alicepw@[::1]:8080/x"),
)


@pytest.mark.parametrize(("label", "url"), WIRE_CASES, ids=[c[0] for c in WIRE_CASES])
def test_canonical_form_matches_what_httpx_sends(label: str, url: str) -> None:
    """The identity's credential must be the one the server actually authenticates.

    If this drifts, the library is keying on a value no server ever sees, and a
    caller who re-encodes their URL replays a miss (or worse, two spellings that
    *are* different credentials collapse).
    """
    wire = _Wire().authorization(url)
    ours = _ours(url)
    assert wire is not None, f"{label}: fixture expected httpx to send Basic auth"
    assert ours == wire, f"{label}: identity {ours!r} != wire {wire!r}"


def test_absent_password_equals_empty_password() -> None:
    """``alice@h`` and ``alice:@h`` are one credential on the wire.

    RFC 7617 has no way to express "no password" distinctly from an empty one:
    both encode to ``base64("alice:")``. Treating them as different credentials
    would be an equivalence claim in the *unsafe* direction for replay (a caller
    who normalises their URL would miss their own recording).
    """
    assert canonical_userinfo_credential("alice") == canonical_userinfo_credential("alice:")
    assert canonical_userinfo_credential("alice") == b"alice:"
    assert _Wire().authorization("http://alice@h.test/x") == b"alice:"


def test_percent_encoding_spellings_of_one_credential_are_equal() -> None:
    """``ali%63e`` and ``alice`` authenticate identically, so they must key alike."""
    assert canonical_userinfo_credential("ali%63e:pw") == canonical_userinfo_credential("alice:pw")


@pytest.mark.parametrize(
    ("left", "right", "reason"),
    [
        ("alice:alicepw", "bob:bobpw", "different user and password"),
        ("alice:pw", "alice:pw2", "different password"),
        ("alice:pw", "bob:pw", "different username"),
        ("alice:", "bob:", "empty password, different user"),
        ("alice:pw", "alice", "password vs absent password"),
        ("a:b:c", "a:b", "colon in password vs not"),
        (":pw", "pw", "empty username vs username"),
    ],
)
def test_different_credentials_produce_different_canonical_forms(
    left: str, right: str, reason: str
) -> None:
    assert canonical_userinfo_credential(left) != canonical_userinfo_credential(right), reason


def test_field_boundaries_are_unambiguous() -> None:
    """The separator is a byte that cannot occur *unescaped* inside a component.

    ``%3A`` decodes to ``:``, so ``user="a:b"`` and ``user="a",pass="b"`` are the
    same wire credential -- RFC 7617 has no post-decoding boundary. What must not
    happen is two *different* wire credentials colliding because the join is
    ambiguous for a different reason. The HMAC then labels the whole octet string,
    so the boundary is pinned by the domain separator, not by string layout.
    """
    assert canonical_userinfo_credential("a%3Ab:c") == canonical_userinfo_credential("a:b%3Ac")


def test_malformed_percent_encoding_does_not_collapse_two_spellings() -> None:
    """A malformed escape is preserved, not silently repaired into another value.

    ``%zz`` is not a valid escape. Whatever the client does with it, the identity
    must not map it onto an unrelated credential such as ``%7a``.
    """
    malformed = canonical_userinfo_credential("alice:pw%zz")
    assert malformed is not None
    assert malformed != canonical_userinfo_credential("alice:pw%7a")
    assert malformed != canonical_userinfo_credential("alice:pwz")


# ---------------------------------------------------------------------------
# Keying behaviour
# ---------------------------------------------------------------------------


def _key(url: str, headers: dict[str, str] | None = None) -> str:
    identity = request_identity(method="POST", url=url, headers=headers or {}, body={"m": 1})
    return request_key(
        {"path": "/x"}, headers or {}, (), redactor=None, key=KEY, identity=identity
    )[0]


def test_userinfo_reaches_the_keyed_fingerprint() -> None:
    """The component must change the *final* key, not just a field on a dataclass.

    A decorative field -- populated and then discarded by canonicalisation -- is
    exactly the Phase 4.6 defect class. This asserts on the key that actually
    selects a recording.
    """
    assert _key("https://alice:pw@h.test/x") != _key("https://bob:pw2@h.test/x")


def test_equivalent_spellings_share_a_key() -> None:
    """Safe-direction equivalence: the same wire credential keys the same."""
    assert _key("https://alice:pw@h.test/x") == _key(
        "https://alice:pw@h.test/x".replace("alice", "ali%63e")
    )


def test_userinfo_is_keyed_by_the_replay_key() -> None:
    """Two replay keys must give two keys for the same credential.

    The credential digest is HMAC'd under the replay key, so possessing the
    cassette without the key must not let anyone confirm a guessed password.
    """
    url = "https://alice:guessable@h.test/x"
    identity = request_identity(method="POST", url=url, headers=[], body=None)
    a = request_key({"path": "/x"}, {}, (), redactor=None, key=b"a" * 32, identity=identity)[0]
    b = request_key({"path": "/x"}, {}, (), redactor=None, key=b"b" * 32, identity=identity)[0]
    assert a != b


def test_userinfo_alone_separates_without_any_materialised_header() -> None:
    """Safety must not depend on httpx converting userinfo to Basic.

    The HTTPX adapter is safe partly because httpx materialises userinfo into an
    HMAC'd ``Authorization`` header. That is a property of a third-party library.
    This test supplies the URL with **no** credential header and requires the key
    to separate anyway, so the contract holds for any adapter.
    """
    assert _key("https://alice:pw@h.test/x", {}) != _key("https://bob:pw2@h.test/x", {})


def test_userinfo_component_uses_a_distinct_domain_label() -> None:
    """A userinfo credential must not collide with an identically-valued header.

    ``https://alice:pw@h/x`` and ``https://h/x`` + ``Authorization: alice:pw``
    are different wire requests (Basic vs a custom scheme), so their keyed
    components must be computed under different domain labels.
    """
    with_userinfo = _key("https://alice:pw@h.test/x")
    header_only = _key("https://h.test/x", {"authorization": "alice:pw"})
    assert with_userinfo != header_only


def test_userinfo_is_not_serialised_into_the_identity() -> None:
    """The comparable form must stay credential-free."""
    identity = request_identity(
        method="POST", url="https://alice:alicepw@h.test/x", headers=[], body=None
    )
    rendered = str(identity.to_dict())
    assert "alicepw" not in rendered
    assert "alice" not in rendered
    assert "alicepw" not in identity.describe()
    assert identity.credential_userinfo == b"alice:alicepw"


def test_no_userinfo_means_no_credential_component() -> None:
    """An ordinary URL must not grow a credential component (key stability)."""
    identity = request_identity(method="POST", url="https://h.test/x", headers=[], body=None)
    assert identity.credential_userinfo is None
    assert identity.secret_bearing is False


def test_explicit_authorization_and_userinfo_are_both_covered() -> None:
    """Conflicting sources: both participate, so neither can be silently dropped.

    ``httpx`` lets userinfo *override* an explicit ``Authorization`` header. The
    identity records both, which is the conservative direction: two requests are
    only equal when both the userinfo and the header agree. Nothing is lost when
    a caller supplies one, and a caller who supplies both gets a distinct key from
    either alone -- documented in ``docs/identity.md``.
    """
    both = _key("https://alice:pw@h.test/x", {"authorization": "Bearer TOKEN"})
    userinfo_only = _key("https://alice:pw@h.test/x")
    header_only = _key("https://h.test/x", {"authorization": "Bearer TOKEN"})
    assert len({both, userinfo_only, header_only}) == 3


# ---------------------------------------------------------------------------
# Keyless refusal: the guard has to be reachable through the API that callers use
# ---------------------------------------------------------------------------


def test_keyless_recording_refuses_a_userinfo_identity(tmp_path, monkeypatch) -> None:
    """Phase 4.9 coverage gap: nothing used to exercise this guard.

    Disabling ``_differs_under_redaction``'s ``identity.secret_bearing`` branch
    left every suite green, which meant a mutation that re-opened keyless userinfo
    recording was invisible to the gate. This drives the public ``record`` path
    with a userinfo identity and requires a refusal that happens before any file
    is written.
    """
    from tapewright.config import Config
    from tapewright.core import Tapewright
    from tapewright.errors import ReplayKeyRequiredError

    monkeypatch.delenv("TAPEWRIGHT_REPLAY_KEY", raising=False)
    monkeypatch.delenv("TAPEWRIGHT_MAC_KEY", raising=False)
    identity = request_identity(
        method="POST", url="https://alice:alicepw@h.test/v1/x", headers=[], body={"m": 1}
    )
    tape = Tapewright("u", config=Config(dir=tmp_path, mode="record"))
    with pytest.raises(ReplayKeyRequiredError):
        tape.record(
            request={"path": "/v1/x", "body": {"m": 1}},
            response_body={"ok": 1},
            identity=identity,
        )
    written = list(tmp_path.glob("*.json"))
    assert written == [], f"a refused record wrote {written}"
    for path in tmp_path.rglob("*"):
        if path.is_file():
            assert "alicepw" not in path.read_text(encoding="utf-8", errors="ignore")


def test_a_userinfo_identity_is_secret_bearing() -> None:
    """The flag is what the refusal above depends on; pin it independently."""
    identity = request_identity(
        method="POST", url="https://alice:alicepw@h.test/v1/x", headers=[], body=None
    )
    assert identity.secret_bearing is True
    plain = request_identity(method="POST", url="https://h.test/v1/x", headers=[], body=None)
    assert plain.secret_bearing is False
