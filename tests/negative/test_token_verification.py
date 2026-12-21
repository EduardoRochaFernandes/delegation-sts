"""Tokens must be rejected by *verification*, not by accident.

Review 0003 proved the previous forgery tests were vacuous: removing signature
verification from ``lookup_token`` entirely left all 64 token tests green,
because the "forged" tokens carried `jti` values that were not in the store, so
the store lookup failed regardless of whether anything was verified.

Every test here therefore uses a **real jti taken from a genuinely issued
token**, so the store lookup succeeds and only the verification step can reject
the forgery. These tests fail if signature checking, issuer checking or `typ`
checking is removed.
"""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime, timedelta

import pytest
from joserfc import jwt as jose
from joserfc.jwk import ECKey

from sts.keystore import KeyStore
from sts.tokens import (
    ACCESS_TOKEN_TYP,
    TokenStore,
    introspection_response,
    issue_access_token,
    lookup_token,
)

from ..conftest import RESOURCE, RegisteredClient  # noqa: TID252

pytestmark = pytest.mark.negative


@pytest.fixture
def issued(settings, keystore):
    """A genuinely issued token, plus everything needed to forge against it."""
    store = TokenStore()
    client = RegisteredClient().to_client(allowed_scopes=["inventory.read"])
    token, record = issue_access_token(
        settings=settings,
        keystore=keystore,
        store=store,
        client=client,
        scope=frozenset({"inventory.read"}),
        audience=RESOURCE,
    )
    return {"token": token, "record": record, "store": store, "client": client}


def _forge(header: dict, claims: dict, key) -> str:
    return jose.encode(header, claims, key)


def _base_claims(settings, jti: str) -> dict:
    now = datetime.now(UTC)
    return {
        "iss": settings.issuer,
        "sub": "attacker",
        "aud": RESOURCE,
        "client_id": "attacker",
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(seconds=300)).timestamp()),
        "jti": jti,
    }


def test_a_real_jti_with_an_attackers_signature_is_rejected(issued, settings, keystore) -> None:
    """The test that the old suite was missing: the jti IS in the store."""
    attacker_key = ECKey.generate_key("P-256", auto_kid=True)
    forged = _forge(
        {"alg": "ES256", "kid": attacker_key.thumbprint(), "typ": ACCESS_TOKEN_TYP},
        _base_claims(settings, issued["record"].jti),
        attacker_key,
    )

    assert issued["store"].get(issued["record"].jti) is not None, "jti must be in the store"
    assert lookup_token(forged, settings=settings, keystore=keystore, store=issued["store"]) is None


def test_a_real_jti_signed_with_a_registered_client_key_is_rejected(
    issued, settings, keystore
) -> None:
    """A client's own key must not be able to mint access tokens."""
    rc = RegisteredClient()
    forged = _forge(
        {"alg": rc.alg, "kid": rc.kid, "typ": ACCESS_TOKEN_TYP},
        _base_claims(settings, issued["record"].jti),
        rc.private_key,
    )

    assert lookup_token(forged, settings=settings, keystore=keystore, store=issued["store"]) is None


def test_a_real_jti_with_the_wrong_issuer_is_rejected(issued, settings, keystore) -> None:
    """Correctly signed by this server, but claiming to come from another."""
    signing = keystore.signing_material()
    claims = _base_claims(settings, issued["record"].jti)
    claims["iss"] = "https://another-sts.example.com"
    forged = _forge(
        {"alg": signing.alg, "kid": signing.kid, "typ": ACCESS_TOKEN_TYP},
        claims,
        signing.private_key,
    )

    assert lookup_token(forged, settings=settings, keystore=keystore, store=issued["store"]) is None


def test_a_real_jti_without_the_access_token_type_is_rejected(issued, settings, keystore) -> None:
    """RFC 9068 §2.1. From Phase 3 this server signs other JWTs too."""
    signing = keystore.signing_material()
    forged = _forge(
        {"alg": signing.alg, "kid": signing.kid, "typ": "JWT"},
        _base_claims(settings, issued["record"].jti),
        signing.private_key,
    )

    assert lookup_token(forged, settings=settings, keystore=keystore, store=issued["store"]) is None


def test_a_real_jti_in_an_unsigned_token_is_rejected(issued, settings, keystore) -> None:
    def b64(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

    unsigned = (
        f"{b64(json.dumps({'alg': 'none', 'typ': ACCESS_TOKEN_TYP}).encode())}."
        f"{b64(json.dumps(_base_claims(settings, issued['record'].jti)).encode())}."
    )

    assert (
        lookup_token(unsigned, settings=settings, keystore=keystore, store=issued["store"]) is None
    )


def test_a_genuine_token_with_a_swapped_kid_is_rejected(issued, settings, keystore) -> None:
    """Changing the header invalidates the signature over it."""
    header_b64, payload_b64, signature = issued["token"].split(".")
    header = json.loads(base64.urlsafe_b64decode(header_b64 + "=" * (-len(header_b64) % 4)))
    header["kid"] = "a" * 43
    swapped = (
        base64.urlsafe_b64encode(json.dumps(header).encode()).rstrip(b"=").decode()
        + f".{payload_b64}.{signature}"
    )

    assert (
        lookup_token(swapped, settings=settings, keystore=keystore, store=issued["store"]) is None
    )


def test_the_genuine_token_is_still_accepted(issued, settings, keystore) -> None:
    """The control: without this, every test above could pass by rejecting everything."""
    found = lookup_token(
        issued["token"], settings=settings, keystore=keystore, store=issued["store"]
    )

    assert found is not None
    assert found.jti == issued["record"].jti


# --- tokens signed by a key that has left the JWKS -----------------------------


def test_a_token_signed_by_a_retired_key_stays_revocable(settings) -> None:
    """Review 0003, finding 2.

    Verifying only against *published* keys meant that retiring a key made its
    outstanding tokens report inactive while remaining unrevoked — the worst of
    both answers. The STS has not stopped having signed them.
    """
    keystore = KeyStore(alg="ES256", retirement_grace_seconds=3600)
    store = TokenStore()
    client = RegisteredClient().to_client(allowed_scopes=["inventory.read"])
    token, record = issue_access_token(
        settings=settings,
        keystore=keystore,
        store=store,
        client=client,
        scope=frozenset({"inventory.read"}),
        audience=RESOURCE,
    )
    old_kid = keystore.active().kid

    keystore.publish_next()
    keystore.promote_next()
    keystore.retire(old_kid)

    assert old_kid not in {k["kid"] for k in keystore.public_jwks()["keys"]}

    found = lookup_token(token, settings=settings, keystore=keystore, store=store)
    assert found is not None, "a retired key's token became unrevocable"
    assert introspection_response(found, settings=settings, store=store)["active"] is True

    assert store.revoke(found.jti) is True
    after = lookup_token(token, settings=settings, keystore=keystore, store=store)
    assert after is not None
    assert introspection_response(after, settings=settings, store=store) == {"active": False}


def test_a_token_survives_eviction_of_its_key_by_the_publication_cap(settings) -> None:
    keystore = KeyStore(alg="ES256", retirement_grace_seconds=3600, max_published_keys=2)
    store = TokenStore()
    client = RegisteredClient().to_client(allowed_scopes=["inventory.read"])
    token, _ = issue_access_token(
        settings=settings,
        keystore=keystore,
        store=store,
        client=client,
        scope=frozenset({"inventory.read"}),
        audience=RESOURCE,
    )
    original_kid = keystore.active().kid

    for _ in range(3):
        keystore.publish_next()
        keystore.promote_next()

    assert original_kid not in {k["kid"] for k in keystore.public_jwks()["keys"]}
    assert lookup_token(token, settings=settings, keystore=keystore, store=store) is not None


# --- signing is atomic ----------------------------------------------------------


def test_the_header_kid_always_matches_the_key_that_signed(settings, keystore) -> None:
    """Review 0003, finding 1: kid and key were read in two lock acquisitions."""
    store = TokenStore()
    client = RegisteredClient().to_client(allowed_scopes=["inventory.read"])

    for _ in range(5):
        token, _ = issue_access_token(
            settings=settings,
            keystore=keystore,
            store=store,
            client=client,
            scope=frozenset({"inventory.read"}),
            audience=RESOURCE,
        )
        header_b64 = token.split(".")[0]
        header = json.loads(base64.urlsafe_b64decode(header_b64 + "=" * (-len(header_b64) % 4)))
        named = keystore.get(header["kid"])
        assert named is not None, "the header names a kid the store does not have"
        # Verifying against only the named key must succeed.
        assert jose.decode(token, named.key, algorithms=[header["alg"]]).claims["jti"]
        keystore.publish_next()
        keystore.promote_next()


def test_signing_material_is_internally_consistent(keystore) -> None:
    material = keystore.signing_material()

    assert material.kid == keystore.active().kid
    assert material.private_key.thumbprint() == material.kid
    assert material.private_key.is_private is True
