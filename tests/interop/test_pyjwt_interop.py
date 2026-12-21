"""Interop: validate this server's output with a library it does not use.

The server signs with ``joserfc``. These tests verify with **PyJWT**, from the
published JWKS and metadata only, with no project code involved in the
verification path. That is the real question a resource server asks: can a stock
library accept these tokens without special handling?
"""

from __future__ import annotations

import json
from datetime import UTC, datetime

import jwt as pyjwt
import pytest
from fastapi.testclient import TestClient
from jwt import PyJWKSet

from sts.app import METADATA_PATH

from ..conftest import RESOURCE, RegisteredClient  # noqa: TID252

pytestmark = pytest.mark.interop


def _jwk_for(http: TestClient, kid: str):
    jwks = PyJWKSet.from_dict(http.get("/jwks.json").json())
    for key in jwks.keys:
        if key.key_id == kid:
            return key
    raise AssertionError(f"kid {kid} is not in the published JWKS")


def _issue(http: TestClient, rc: RegisteredClient, settings) -> str:
    response = http.post("/token", data=rc.form(settings, grant_type="client_credentials"))
    assert response.status_code == 200, response.text
    return response.json()["access_token"]


def test_pyjwt_validates_an_issued_token_from_the_published_jwks(
    client: TestClient, registered_client: RegisteredClient, settings
) -> None:
    token = _issue(client, registered_client, settings)
    kid = pyjwt.get_unverified_header(token)["kid"]

    claims = pyjwt.decode(
        token,
        key=_jwk_for(client, kid).key,
        algorithms=["ES256"],
        audience=RESOURCE,
        issuer=settings.issuer,
        options={"require": ["exp", "iat", "iss", "aud", "sub", "jti"]},
    )

    assert claims["client_id"] == registered_client.client_id
    assert claims["sub"] == registered_client.client_id
    assert claims["iss"] == settings.issuer
    assert claims["aud"] == RESOURCE


def test_the_access_token_header_follows_rfc9068(
    client: TestClient, registered_client: RegisteredClient, settings
) -> None:
    """RFC 9068 §2.1 requires the ``at+jwt`` type, which is what stops an access
    token being replayed as a client assertion."""
    token = _issue(client, registered_client, settings)

    header = pyjwt.get_unverified_header(token)

    assert header["typ"] == "at+jwt"
    assert header["alg"] == "ES256"
    assert header["kid"]


def test_pyjwt_rejects_a_token_with_the_wrong_audience(
    client: TestClient, registered_client: RegisteredClient, settings
) -> None:
    """Proves `aud` is really carried, by having an independent library enforce it."""
    token = _issue(client, registered_client, settings)
    kid = pyjwt.get_unverified_header(token)["kid"]

    with pytest.raises(pyjwt.InvalidAudienceError):
        pyjwt.decode(
            token,
            key=_jwk_for(client, kid).key,
            algorithms=["ES256"],
            audience="https://somewhere.else/api",
            issuer=settings.issuer,
        )


def test_pyjwt_rejects_a_tampered_token(
    client: TestClient, registered_client: RegisteredClient, settings
) -> None:
    token = _issue(client, registered_client, settings)
    kid = pyjwt.get_unverified_header(token)["kid"]
    header_b64, payload_b64, signature = token.split(".")
    tampered = f"{header_b64}.{payload_b64[:-4]}AAAA.{signature}"

    with pytest.raises(pyjwt.InvalidTokenError):
        pyjwt.decode(
            tampered,
            key=_jwk_for(client, kid).key,
            algorithms=["ES256"],
            audience=RESOURCE,
            issuer=settings.issuer,
        )


def test_the_published_jwks_parses_as_a_standard_key_set(client: TestClient) -> None:
    """PyJWKSet is strict; if it parses, a resource server's library will too."""
    body = client.get("/jwks.json").json()

    key_set = PyJWKSet.from_dict(body)

    assert key_set.keys
    for key in key_set.keys:
        assert key.key_id
        assert key.public_key_use == "sig"


def test_the_metadata_document_is_parseable_and_self_consistent(
    client: TestClient, settings
) -> None:
    """A stand-in for a third-party metadata parser: every advertised URL is
    absolute, under the issuer, and the document round-trips as JSON."""
    doc = client.get(METADATA_PATH).json()

    assert json.loads(json.dumps(doc)) == doc
    assert doc["issuer"] == settings.issuer
    for member, value in doc.items():
        if member.endswith(("_endpoint", "_uri")):
            assert value.startswith(settings.issuer), f"{member} is not under the issuer"


def test_a_revoked_token_still_verifies_cryptographically(
    client: TestClient, registered_client: RegisteredClient, settings
) -> None:
    """The point of introspection, stated as a test.

    Revocation is server-side state. A revoked JWT keeps a valid signature until
    it expires, so a resource server that only checks the signature will keep
    accepting it. Anything needing prompt revocation must introspect.
    """
    token = _issue(client, registered_client, settings)
    kid = pyjwt.get_unverified_header(token)["kid"]

    client.post("/revoke", data={**registered_client.form(settings), "token": token})

    # Still cryptographically valid...
    claims = pyjwt.decode(
        token,
        key=_jwk_for(client, kid).key,
        algorithms=["ES256"],
        audience=RESOURCE,
        issuer=settings.issuer,
    )
    assert claims["jti"]
    assert datetime.fromtimestamp(claims["exp"], tz=UTC) > datetime.now(UTC)

    # ...but introspection reports it inactive.
    introspection = client.post(
        "/introspect", data={**registered_client.form(settings), "token": token}
    )
    assert introspection.json() == {"active": False}
