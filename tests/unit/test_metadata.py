"""RFC 8414 metadata document."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from sts.app import METADATA_PATH
from sts.config import TOKEN_EXCHANGE_GRANT, Settings
from sts.metadata import authorization_server_metadata

# Members RFC 8414 s2 marks REQUIRED that apply to an AS with no front channel.
REQUIRED_MEMBERS = {"issuer", "response_types_supported"}


def _doc(settings: Settings, **kwargs):
    """Discovery-only shape: jwks_uri alone, as Phase 1a served it."""
    kwargs.setdefault("endpoints", {"jwks_uri": settings.jwks_uri})
    return authorization_server_metadata(settings, **kwargs)


def _doc_with_token_endpoint(settings: Settings, grant_types=()):
    return authorization_server_metadata(
        settings,
        endpoints={"jwks_uri": settings.jwks_uri, "token_endpoint": settings.token_endpoint},
        grant_types=grant_types,
    )


def test_metadata_served_at_the_well_known_path(client: TestClient) -> None:
    response = client.get(METADATA_PATH)
    assert response.status_code == 200
    assert response.json()["issuer"] == "http://localhost:8000"


def test_required_members_present(settings: Settings) -> None:
    assert REQUIRED_MEMBERS <= set(_doc(settings))


def test_no_authorization_endpoint_is_advertised(settings: Settings) -> None:
    """There is no front channel. See ADR 0001."""
    doc = _doc(settings)
    assert "authorization_endpoint" not in doc
    assert doc["response_types_supported"] == []
    # RFC 8414 s3.2: "Claims with zero elements MUST be omitted". The one above
    # is the exception, because s2 makes that member REQUIRED.
    assert [name for name, value in doc.items() if value == []] == ["response_types_supported"]


def test_nothing_unimplemented_is_advertised(settings: Settings) -> None:
    """With only a jwks_uri registered, nothing else may appear."""
    doc = _doc(settings)
    for absent in (
        "token_endpoint",
        "introspection_endpoint",
        "revocation_endpoint",
        "grant_types_supported",
        "token_endpoint_auth_methods_supported",
        "subject_token_types_supported",
    ):
        assert absent not in doc, f"{absent} advertised but not implemented"


def test_grant_types_cannot_be_advertised_without_a_token_endpoint(settings: Settings) -> None:
    with pytest.raises(ValueError, match="without a token_endpoint"):
        _doc(settings, grant_types=["client_credentials"])


def test_grant_types_must_be_stated_when_a_token_endpoint_exists(settings: Settings) -> None:
    """RFC 8414 defaults the member to authorization_code + implicit if omitted.

    Staying silent would advertise two flows this server does not have, so the
    member is mandatory here even when the answer is "none".
    """
    with pytest.raises(ValueError, match="RFC 8414 defaults"):
        authorization_server_metadata(
            settings,
            endpoints={"jwks_uri": settings.jwks_uri, "token_endpoint": settings.token_endpoint},
            grant_types=None,
        )


def test_an_empty_grant_type_list_is_emitted_not_omitted(settings: Settings) -> None:
    doc = _doc_with_token_endpoint(settings, grant_types=())
    assert doc["grant_types_supported"] == []


def test_the_running_server_advertises_exactly_what_it_implements(client: TestClient) -> None:
    """What the running server actually serves right now.

    This test is rewritten at each phase boundary on purpose: it is the one that
    fails loudly if the metadata and the routes ever drift apart.
    """
    from sts.app import SUPPORTED_GRANT_TYPES

    doc = client.get(METADATA_PATH).json()

    assert doc["token_endpoint"].endswith("/token")
    assert doc["introspection_endpoint"].endswith("/introspect")
    assert doc["revocation_endpoint"].endswith("/revoke")
    assert doc["grant_types_supported"] == list(SUPPORTED_GRANT_TYPES)
    for prefix in ("token_endpoint", "introspection_endpoint", "revocation_endpoint"):
        assert doc[f"{prefix}_auth_methods_supported"] == ["private_key_jwt"]
        assert doc[f"{prefix}_auth_signing_alg_values_supported"]
    # Still unimplemented, so still unadvertised.
    assert "authorization_endpoint" not in doc
    assert "registration_endpoint" not in doc


def test_auth_members_appear_only_alongside_their_endpoint(settings: Settings) -> None:
    """RFC 8414 requires the signing-alg member whenever private_key_jwt is offered."""
    doc = authorization_server_metadata(
        settings,
        endpoints={
            "jwks_uri": settings.jwks_uri,
            "token_endpoint": settings.token_endpoint,
            "introspection_endpoint": settings.introspection_endpoint,
        },
        grant_types=["client_credentials", TOKEN_EXCHANGE_GRANT],
    )

    for prefix in ("token_endpoint", "introspection_endpoint"):
        assert doc[f"{prefix}_auth_methods_supported"] == ["private_key_jwt"]
        assert doc[f"{prefix}_auth_signing_alg_values_supported"]

    # revocation_endpoint was not registered, so neither may its auth members be.
    assert "revocation_endpoint_auth_methods_supported" not in doc
    assert "revocation_endpoint_auth_signing_alg_values_supported" not in doc
    assert TOKEN_EXCHANGE_GRANT in doc["grant_types_supported"]


def test_no_shared_secret_auth_method_is_ever_offered(settings: Settings) -> None:
    doc = authorization_server_metadata(
        settings,
        endpoints={"jwks_uri": settings.jwks_uri, "token_endpoint": settings.token_endpoint},
        grant_types=["client_credentials"],
    )
    methods = doc["token_endpoint_auth_methods_supported"]
    assert methods == ["private_key_jwt"]
    assert not any("secret" in m for m in methods)


def test_no_symmetric_or_none_signing_algorithms_are_offered(settings: Settings) -> None:
    doc = _doc_with_token_endpoint(settings)
    algs = doc["token_endpoint_auth_signing_alg_values_supported"]
    assert "none" not in algs
    assert not any(a.startswith("HS") for a in algs)


def test_metadata_is_cacheable(client: TestClient) -> None:
    assert "max-age" in client.get(METADATA_PATH).headers["cache-control"]
