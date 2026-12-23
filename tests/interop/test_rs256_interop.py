"""Interop on the RS256 path.

ES256 is the default and the rest of the suite exercises it. The server also
advertises RS256, for clients and resource servers that cannot do elliptic
curves, and an advertised algorithm nobody has checked end to end is a claim,
not a feature. These tests run the whole chain with RSA keys on every side and
check the result with PyJWT, which shares no code with the server.
"""

from __future__ import annotations

import jwt as pyjwt
import pytest
from jwt import PyJWKSet

from verifier.verify_chain import verify_bundle

from ..chains import build_chain, claims_of  # noqa: TID252
from ..conftest import THIRD_RESOURCE  # noqa: TID252

pytestmark = pytest.mark.interop


@pytest.fixture(scope="module")
def rsa_chain():
    """RSA client keys and an RSA server key: no elliptic curve anywhere."""
    return build_chain(client_alg="RS256", server_alg="RS256")


def test_the_server_advertises_and_publishes_an_rsa_key(rsa_chain) -> None:
    http = rsa_chain["http"]
    metadata = http.get("/.well-known/oauth-authorization-server").json()
    jwks = http.get("/jwks.json").json()

    assert "RS256" in metadata["token_endpoint_auth_signing_alg_values_supported"]
    assert {key["kty"] for key in jwks["keys"]} == {"RSA"}
    assert all(key["alg"] == "RS256" for key in jwks["keys"])


def test_pyjwt_validates_a_delegated_rs256_token_from_the_published_jwks(rsa_chain) -> None:
    token = rsa_chain["tokens"][2]
    header = pyjwt.get_unverified_header(token)
    published = PyJWKSet.from_dict(rsa_chain["http"].get("/jwks.json").json())
    key = next(k for k in published.keys if k.key_id == header["kid"])

    claims = pyjwt.decode(
        token,
        key=key.key,
        algorithms=["RS256"],
        audience=THIRD_RESOURCE,
        issuer=rsa_chain["settings"].issuer,
        options={"require": ["exp", "iat", "iss", "aud", "sub", "jti"]},
    )

    assert header["alg"] == "RS256"
    assert header["typ"] == "at+jwt"
    assert claims["act"] == {"sub": "backend", "act": {"sub": "frontend"}}


def test_pyjwt_refuses_the_rs256_token_as_an_es256_one(rsa_chain) -> None:
    """The verifying side fixes the algorithm; the token does not get a vote."""
    token = rsa_chain["tokens"][2]
    published = PyJWKSet.from_dict(rsa_chain["http"].get("/jwks.json").json())

    with pytest.raises(pyjwt.InvalidTokenError):
        pyjwt.decode(token, key=published.keys[0].key, algorithms=["ES256"])


def test_a_chain_signed_with_rsa_client_keys_verifies_offline(rsa_chain) -> None:
    result = verify_bundle(
        rsa_chain["bundle"],
        trusted_keys=rsa_chain["keys"],
        expected_issuer=rsa_chain["settings"].issuer,
    )

    assert result.ok, result.failures
    assert [hop["verified"] for hop in result.hops] == [True, True, True]


def test_rsa_clients_against_an_elliptic_curve_server_also_verify() -> None:
    """The two choices are independent; a mixed deployment has to work too."""
    mixed = build_chain(client_alg="RS256", server_alg="ES256")

    result = verify_bundle(
        mixed["bundle"], trusted_keys=mixed["keys"], expected_issuer="http://localhost:8000"
    )

    assert result.ok, result.failures
    assert pyjwt.get_unverified_header(mixed["tokens"][2])["alg"] == "ES256"
    assert pyjwt.get_unverified_header(mixed["hops"][0])["alg"] == "RS256"
    assert claims_of(mixed["tokens"][2])["chain_hash"]
