"""The most important tests in the project: private key material must never escape.

A JWKS that leaks ``d`` hands an attacker the ability to mint tokens as the STS.
These run against the key store, the live HTTP endpoint, and the error path, and
they scan recursively rather than checking a fixed field list, so a change in the
JOSE library cannot quietly start leaking.
"""

from __future__ import annotations

from typing import Any

import pytest
from fastapi.testclient import TestClient

from sts.app import create_app
from sts.config import Settings
from sts.keystore import PRIVATE_JWK_MEMBERS, KeyStore, KeyStoreError

pytestmark = pytest.mark.negative

GRACE = 3600


def _collect_keys(obj: Any, found: set[str] | None = None) -> set[str]:
    """Every mapping key appearing anywhere in a nested structure."""
    found = found if found is not None else set()
    if isinstance(obj, dict):
        for k, v in obj.items():
            found.add(k)
            _collect_keys(v, found)
    elif isinstance(obj, list):
        for item in obj:
            _collect_keys(item, found)
    return found


def _rotated_store(alg: str) -> KeyStore:
    store = KeyStore(alg=alg, retirement_grace_seconds=GRACE)
    store.publish_next()
    store.promote_next()
    return store


def _app(store: KeyStore, alg: str, **kwargs) -> TestClient:
    settings = Settings(issuer="http://localhost:8000", signing_alg=alg)
    return TestClient(create_app(settings=settings, keystore=store), **kwargs)


def test_public_jwks_contains_no_private_members(any_alg: str) -> None:
    store = _rotated_store(any_alg)
    leaked = _collect_keys(store.public_jwks()) & PRIVATE_JWK_MEMBERS
    assert leaked == set(), f"private JWK members published: {sorted(leaked)}"


def test_jwks_endpoint_contains_no_private_members(any_alg: str) -> None:
    store = _rotated_store(any_alg)
    body = _app(store, any_alg).get("/jwks.json").json()
    leaked = _collect_keys(body) & PRIVATE_JWK_MEMBERS
    assert leaked == set(), f"private JWK members served over HTTP: {sorted(leaked)}"


def test_every_private_scalar_is_absent_from_the_response_body(any_alg: str) -> None:
    """Checks the values, not just the member names, for every private member.

    For RSA this covers p, q, dp, dq and qi, not only d.
    """
    store = _rotated_store(any_alg)
    private_jwk = store.signing_key().as_dict(private=True)
    secrets = {m: v for m, v in private_jwk.items() if m in PRIVATE_JWK_MEMBERS}
    assert secrets, "expected the private key to expose at least one private member"

    raw = _app(store, any_alg).get("/jwks.json").text

    for member, value in secrets.items():
        assert value not in raw, f"private member {member} leaked into the JWKS body"


def test_snapshots_cannot_reach_private_material(any_alg: str) -> None:
    store = _rotated_store(any_alg)
    for record in store.published():
        assert record.key.is_private is False
        assert _collect_keys(record.public_jwk()) & PRIVATE_JWK_MEMBERS == set()


def test_repr_of_a_snapshot_does_not_include_key_material(any_alg: str) -> None:
    store = _rotated_store(any_alg)
    record = store.active()
    text = repr(record)
    private_jwk = store.signing_key().as_dict(private=True)
    for member, value in private_jwk.items():
        if member in PRIVATE_JWK_MEMBERS:
            assert value not in text


def test_healthz_exposes_no_key_material() -> None:
    store = KeyStore(alg="ES256", retirement_grace_seconds=GRACE)
    body = _app(store, "ES256").get("/healthz").json()
    assert set(body) == {
        "status",
        "active_kid",
        "published_keys",
        "registered_clients",
        "live_tokens",
        "recorded_hops",
    }
    assert _collect_keys(body) & PRIVATE_JWK_MEMBERS == set()


def test_publication_fails_loudly_if_a_private_member_appears(monkeypatch) -> None:
    """If the JOSE library ever starts returning ``d``, publication must abort."""
    store = KeyStore(alg="ES256", retirement_grace_seconds=GRACE)
    record = store.active()
    monkeypatch.setattr(
        type(record),
        "public_jwk",
        lambda self: {"kty": "EC", "kid": self.kid, "d": "leak"},
    )
    with pytest.raises(KeyStoreError, match="private members"):
        store.public_jwks()


def test_the_error_path_does_not_leak_either(monkeypatch) -> None:
    """When publication aborts, the HTTP 500 must not carry the material."""
    store = KeyStore(alg="ES256", retirement_grace_seconds=GRACE)
    record = store.active()
    monkeypatch.setattr(
        type(record),
        "public_jwk",
        lambda self: {"kty": "EC", "kid": self.kid, "d": "SENTINEL-PRIVATE-VALUE"},
    )
    client = _app(store, "ES256", raise_server_exceptions=False)

    response = client.get("/jwks.json")

    assert response.status_code == 500
    assert "SENTINEL-PRIVATE-VALUE" not in response.text
