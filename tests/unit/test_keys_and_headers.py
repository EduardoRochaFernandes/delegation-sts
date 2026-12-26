"""What this server accepts as a public key and as a JOSE header.

One rule for each, whoever sent it: a registered client or the key in a DPoP
proof. Before, a coordinate with a zero byte in front loaded here and not in the
verifier, so its owner could sign hops that nobody could audit; and a 1024-bit
modulus with zeros in front passed a check for 2048.
"""

from __future__ import annotations

import base64
import json
from typing import Any

import pytest
from joserfc.jwk import ECKey, OctKey, RSAKey

from sts.clients import MAX_KID_LENGTH, ClientRegistry, ClientRegistryError
from sts.jose import MAX_RSA_BITS, UnusableKey, media_type, needs_an_extension, read_public_key
from sts.scopes import split_scope

from ..conftest import RegisteredClient  # noqa: TID252

EC = ECKey.generate_key("P-256").as_dict(private=False)
RSA = RSAKey.generate_key(2048).as_dict(private=False)


def _raw(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _text(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _rsa(bits: int) -> dict[str, Any]:
    """A modulus of this many bits. Nobody could sign with it; its size is all
    that is looked at."""
    return RSA | {"n": _text(((1 << (bits - 1)) | 1).to_bytes((bits + 7) // 8, "big"))}


# --- keys ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("jwk", "code"),
    [
        (None, "missing"),
        ("a key", "missing"),
        (ECKey.generate_key("P-256").as_dict(private=True), "private"),
        (OctKey.generate_key(256).as_dict(), "private"),
        ({"kty": "OKP", "crv": "Ed25519", "x": EC["x"]}, "type"),
        ({}, "type"),
        (ECKey.generate_key("P-384").as_dict(private=False), "curve"),
        (EC | {"x": _text(b"\x00" + _raw(EC["x"]))}, "not_canonical"),
        (EC | {"y": _text(b"\x00" + _raw(EC["y"]))}, "not_canonical"),
        (EC | {"x": _text(_raw(EC["x"])[1:])}, "not_canonical"),
        (EC | {"x": EC["x"] + "="}, "not_canonical"),
        (EC | {"x": 5}, "unreadable"),
        (EC | {"x": "é"}, "unreadable"),
        ({k: v for k, v in EC.items() if k != "y"}, "unreadable"),
        (EC | {"y": EC["x"]}, "unreadable"),  # right shape, not on the curve
        (RSA | {"n": _text(b"\x00" + _raw(RSA["n"]))}, "not_canonical"),
        (RSA | {"e": _text(b"\x00" + _raw(RSA["e"]))}, "not_canonical"),
        (RSA | {"e": _text(b"\x01")}, "unreadable"),
        (_rsa(2047), "too_small"),
        (_rsa(1024) | {"n": _text(bytes(128) + _raw(_rsa(1024)["n"]))}, "not_canonical"),
        (_rsa(MAX_RSA_BITS + 1), "too_large"),
    ],
)
def test_a_key_that_is_not_accepted_and_why(jwk, code) -> None:
    with pytest.raises(UnusableKey) as refused:
        read_public_key(jwk)
    assert refused.value.code == code
    assert len(str(refused.value)) > 10, "a reason a person can act on"


@pytest.mark.parametrize("jwk", [EC, RSA, _rsa(2048), _rsa(MAX_RSA_BITS)])
def test_a_key_that_is_accepted(jwk) -> None:
    assert read_public_key(jwk).is_private is False


@pytest.mark.parametrize(("jwk", "alg"), [(EC, "RS256"), (RSA, "ES256")])
def test_a_key_has_to_be_for_the_algorithm(jwk, alg) -> None:
    with pytest.raises(UnusableKey) as refused:
        read_public_key(jwk, alg=alg)
    assert refused.value.code == "alg_mismatch"


# --- keys in the registry -------------------------------------------------------------


def _register(**changes: Any) -> ClientRegistry:
    agent = RegisteredClient("agent")
    jwk = {k: v for k, v in (agent.public_jwk | changes).items() if v is not None}
    return ClientRegistry.from_mapping({"clients": {"agent": agent.registry_entry(jwks=[jwk])}})


@pytest.mark.parametrize(
    ("changes", "said"),
    [
        ({"alg": "RS256"}, "RS256"),
        ({"alg": "ES384"}, "ES384"),
        ({"use": "enc"}, "use"),
        ({"key_ops": ["sign"]}, "key_ops"),
        ({"key_ops": []}, "key_ops"),
        ({"kid": "k" * (MAX_KID_LENGTH + 1)}, "kid"),
        ({"kid": 7}, "kid"),
        ({"kid": ""}, "kid"),
        ({"x": EC["x"] + "="}, "base64url"),
    ],
)
def test_a_registered_key_that_could_never_be_used_stops_the_server(changes, said) -> None:
    """It used to load, and the client found out by being refused, with an
    answer that does not say why."""
    with pytest.raises(ClientRegistryError, match=said) as refused:
        _register(**changes)
    assert "agent" in str(refused.value)


@pytest.mark.parametrize(
    "changes",
    [
        {},
        {"alg": None, "use": None},
        {"key_ops": ["verify"]},
        {"key_ops": ["sign", "verify"]},
        {"kid": "k" * MAX_KID_LENGTH},
        {"added": "2026"},
    ],
)
def test_a_registered_key_that_can_be_used(changes) -> None:
    assert len(_register(**changes)) == 1


def test_two_clients_cannot_share_a_key_however_it_is_written() -> None:
    """The comparison is by thumbprint, which is a hash of the text. With one
    spelling allowed for each number there is one thumbprint for each key."""
    one, two = RegisteredClient("one"), RegisteredClient("two")
    entry = two.registry_entry(jwks=[one.public_jwk])
    with pytest.raises(ClientRegistryError, match="same key"):
        ClientRegistry.from_mapping({"clients": {"one": one.registry_entry(), "two": entry}})
    padded = one.public_jwk | {"x": _text(b"\x00" + _raw(one.public_jwk["x"]))}
    with pytest.raises(ClientRegistryError, match="32 bytes"):
        ClientRegistry.from_mapping(
            {"clients": {"one": one.registry_entry(), "two": entry | {"jwks": [padded]}}}
        )


def test_a_registry_saved_as_utf_16_is_an_error_that_says_so(tmp_path) -> None:
    """What ``>`` writes in Windows PowerShell."""
    path = tmp_path / "clients.json"
    path.write_text(json.dumps({"clients": {}}), encoding="utf-16")
    with pytest.raises(ClientRegistryError, match="UTF-16"):
        ClientRegistry.from_file(path)


# --- headers --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("typ", "read_as"),
    [
        ("dlg+jwt", "dlg+jwt"),
        ("DLG+JWT", "dlg+jwt"),
        ("application/dlg+jwt", "dlg+jwt"),
        ("Application/DLG+jwt", "dlg+jwt"),
        ("application/", "application/"),
        ("application/a/dlg+jwt", "application/a/dlg+jwt"),
        ("text/dlg+jwt", "text/dlg+jwt"),
        (None, None),
        (["dlg+jwt"], None),
    ],
)
def test_a_media_type_is_read_in_one_spelling(typ, read_as) -> None:
    assert media_type(typ) == read_as


@pytest.mark.parametrize(
    ("header", "needed"),
    [
        ({"alg": "ES256"}, False),
        ({"b64": True}, False),
        ({"b64": False}, True),
        ({"b64": 1}, True),
        ({"crit": ["b64"], "b64": True}, True),
        ({"crit": []}, True),
        ({"crit": None}, True),
    ],
)
def test_a_header_that_asks_for_an_extension(header, needed) -> None:
    assert needs_an_extension(header) is needed


# --- scope -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "read_as"),
    [
        ("read", {"read"}),
        ("  read   write ", {"read", "write"}),
        ("", set()),
        ("a:b/c.d!", {"a:b/c.d!"}),
        ("read\twrite", None),
        ("read\nwrite", None),
        ("read\u00a0write", None),
        ("léger", None),
        ('a"b', None),
        ("a\\b", None),
    ],
)
def test_a_scope_list_is_separated_by_spaces_and_nothing_else(value, read_as) -> None:
    assert split_scope(value) == read_as


def test_the_registry_holds_scopes_to_the_same_syntax() -> None:
    entry = RegisteredClient("agent").registry_entry(allowed_scopes=["léger"])
    with pytest.raises(ClientRegistryError, match="6749 s3.3"):
        ClientRegistry.from_mapping({"clients": {"agent": entry}})
