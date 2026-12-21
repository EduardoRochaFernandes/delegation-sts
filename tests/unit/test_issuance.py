"""Token issuance, introspection and revocation over HTTP."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from sts.app import METADATA_PATH, create_app
from sts.clients import ClientRegistry
from sts.config import Settings
from sts.replay import JtiCache
from sts.tokens import TokenStore

from ..conftest import RESOURCE, RegisteredClient  # noqa: TID252


def _issue(http: TestClient, rc: RegisteredClient, settings, **extra):
    body = rc.form(settings, grant_type="client_credentials")
    body.update(extra)
    return http.post("/token", data=body)


# --- issuance ----------------------------------------------------------------


def test_client_credentials_issues_a_token(
    client: TestClient, registered_client: RegisteredClient, settings
) -> None:
    response = _issue(client, registered_client, settings)

    assert response.status_code == 200
    body = response.json()
    assert body["token_type"] == "Bearer"
    assert body["expires_in"] == settings.access_token_ttl_seconds
    assert body["access_token"].count(".") == 2
    assert body["scope"] == "inventory.read"


def test_the_token_response_is_never_cached(
    client: TestClient, registered_client: RegisteredClient, settings
) -> None:
    response = _issue(client, registered_client, settings)
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["pragma"] == "no-cache"


def test_a_narrower_scope_can_be_requested(settings, keystore, registered_client) -> None:
    registry = ClientRegistry.from_mapping(
        {
            "clients": {
                registered_client.client_id: registered_client.registry_entry(
                    allowed_scopes=["inventory.read", "inventory.write"]
                )
            }
        }
    )
    http = TestClient(
        create_app(
            settings=settings,
            keystore=keystore,
            registry=registry,
            jti_cache=JtiCache(),
            token_store=TokenStore(),
        )
    )

    response = _issue(http, registered_client, settings, scope="inventory.read")

    assert response.json()["scope"] == "inventory.read"


def test_requesting_an_unpermitted_scope_is_refused(
    client: TestClient, registered_client: RegisteredClient, settings
) -> None:
    response = _issue(client, registered_client, settings, scope="inventory.read admin")

    assert response.status_code == 400
    assert response.json()["error"] == "invalid_scope"


def test_an_unknown_resource_is_refused(
    client: TestClient, registered_client: RegisteredClient, settings
) -> None:
    response = _issue(client, registered_client, settings, resource="https://evil.example.com")

    assert response.status_code == 400
    assert response.json()["error"] == "invalid_target"


def test_a_server_with_no_audience_configured_refuses_to_issue(
    keystore, registry, registered_client
) -> None:
    """An access token with a guessed audience is a token replayable anywhere."""
    settings = Settings(issuer="http://localhost:8000", resource_audiences=())
    http = TestClient(
        create_app(
            settings=settings,
            keystore=keystore,
            registry=registry,
            jti_cache=JtiCache(),
            token_store=TokenStore(),
        )
    )

    response = _issue(http, registered_client, settings)

    assert response.status_code == 400
    assert response.json()["error"] == "invalid_target"


def test_an_unknown_grant_type_is_still_refused(
    client: TestClient, registered_client: RegisteredClient, settings
) -> None:
    body = registered_client.form(settings, grant_type="urn:example:nope")
    response = client.post("/token", data=body)

    assert response.status_code == 400
    assert response.json()["error"] == "unsupported_grant_type"


def test_issuance_requires_authentication(client: TestClient) -> None:
    response = client.post("/token", data={"grant_type": "client_credentials"})

    assert response.status_code == 400
    assert response.json()["error"] == "invalid_request"
    assert "access_token" not in response.text


def test_metadata_now_advertises_the_implemented_grant(client: TestClient) -> None:
    doc = client.get(METADATA_PATH).json()

    from sts.app import SUPPORTED_GRANT_TYPES

    assert doc["grant_types_supported"] == list(SUPPORTED_GRANT_TYPES)
    assert "urn:ietf:params:oauth:grant-type:token-exchange" in doc["grant_types_supported"]
    assert doc["introspection_endpoint"].endswith("/introspect")
    assert doc["revocation_endpoint"].endswith("/revoke")
    assert doc["introspection_endpoint_auth_signing_alg_values_supported"]
    assert doc["revocation_endpoint_auth_signing_alg_values_supported"]


# --- introspection -------------------------------------------------------------


def test_a_client_can_introspect_its_own_token(
    client: TestClient, registered_client: RegisteredClient, settings
) -> None:
    token = _issue(client, registered_client, settings).json()["access_token"]

    body = client.post(
        "/introspect", data={**registered_client.form(settings), "token": token}
    ).json()

    assert body["active"] is True
    assert body["client_id"] == registered_client.client_id
    assert body["aud"] == RESOURCE


def test_introspecting_an_unknown_token_reports_inactive(
    client: TestClient, registered_client: RegisteredClient, settings
) -> None:
    body = client.post(
        "/introspect", data={**registered_client.form(settings), "token": "not.a.token"}
    ).json()

    assert body == {"active": False}


def test_introspection_requires_authentication(client: TestClient) -> None:
    response = client.post("/introspect", data={"token": "x"})
    assert response.status_code == 400
    assert response.json()["error"] == "invalid_request"


def test_introspection_responses_are_never_cached(
    client: TestClient, registered_client: RegisteredClient, settings
) -> None:
    token = _issue(client, registered_client, settings).json()["access_token"]
    response = client.post("/introspect", data={**registered_client.form(settings), "token": token})
    assert response.headers["cache-control"] == "no-store"


# --- revocation -----------------------------------------------------------------


def test_revoking_a_token_makes_it_inactive(
    client: TestClient, registered_client: RegisteredClient, settings
) -> None:
    token = _issue(client, registered_client, settings).json()["access_token"]

    revoked = client.post("/revoke", data={**registered_client.form(settings), "token": token})

    assert revoked.status_code == 200
    body = client.post(
        "/introspect", data={**registered_client.form(settings), "token": token}
    ).json()
    assert body == {"active": False}


def test_revoking_an_unknown_token_still_returns_200(
    client: TestClient, registered_client: RegisteredClient, settings
) -> None:
    """RFC 7009 §2.2: an invalid token is not an error."""
    response = client.post(
        "/revoke", data={**registered_client.form(settings), "token": "not.a.token"}
    )
    assert response.status_code == 200


def test_revoking_twice_is_idempotent(
    client: TestClient, registered_client: RegisteredClient, settings
) -> None:
    token = _issue(client, registered_client, settings).json()["access_token"]

    first = client.post("/revoke", data={**registered_client.form(settings), "token": token})
    second = client.post("/revoke", data={**registered_client.form(settings), "token": token})

    assert (first.status_code, second.status_code) == (200, 200)


@pytest.mark.parametrize("hint", ["refresh_token", "id_token", "nonsense"])
def test_an_unknown_token_type_hint_is_ignored(
    hint: str, client: TestClient, registered_client: RegisteredClient, settings
) -> None:
    """RFC 7009 §2.1: the hint is only a hint, so the server widens its search
    rather than refusing. Refusing broke stock clients that always send one."""
    response = client.post(
        "/revoke",
        data={**registered_client.form(settings), "token": "x", "token_type_hint": hint},
    )

    assert response.status_code == 200


def test_the_supported_token_type_hint_is_accepted(
    client: TestClient, registered_client: RegisteredClient, settings
) -> None:
    token = _issue(client, registered_client, settings).json()["access_token"]
    response = client.post(
        "/revoke",
        data={
            **registered_client.form(settings),
            "token": token,
            "token_type_hint": "access_token",
        },
    )
    assert response.status_code == 200


def test_revocation_requires_authentication(client: TestClient) -> None:
    response = client.post("/revoke", data={"token": "x"})
    assert response.status_code == 400
    assert response.json()["error"] == "invalid_request"


def test_healthz_counts_live_tokens(
    client: TestClient, registered_client: RegisteredClient, settings
) -> None:
    assert client.get("/healthz").json()["live_tokens"] == 0
    _issue(client, registered_client, settings)
    assert client.get("/healthz").json()["live_tokens"] == 1
