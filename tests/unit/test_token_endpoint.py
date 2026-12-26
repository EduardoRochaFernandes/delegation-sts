"""The token endpoint over HTTP.

Phase 1b authenticates the client and then refuses, because no grant type is
implemented. That order is deliberate: an unauthenticated caller must not be
able to discover which grants exist by probing.
"""

from __future__ import annotations

import uuid

import pytest
from fastapi.testclient import TestClient

from sts.clientauth import CLIENT_ASSERTION_TYPE

from ..conftest import RegisteredClient  # noqa: TID252


def test_a_valid_client_authenticates(
    client: TestClient, registered_client: RegisteredClient, settings
) -> None:
    """Phase 2 implements client_credentials, so this now yields a token.

    Until Phase 2 it asserted `unsupported_grant_type`; the authentication half
    of the assertion is what still matters here.
    """
    response = client.post(
        "/token", data=registered_client.form(settings, grant_type="client_credentials")
    )

    assert response.status_code == 200
    assert response.json()["access_token"]


def test_an_invalid_assertion_gets_400_invalid_client(
    client: TestClient, registered_client: RegisteredClient, settings
) -> None:
    body = registered_client.form(settings, claims={"aud": "https://evil.example.com"})

    response = client.post("/token", data=body)

    assert response.status_code == 400
    assert response.json()["error"] == "invalid_client"


def test_a_missing_assertion_gets_400_invalid_client(client: TestClient) -> None:
    """RFC 6749 s5.2 lists "no client authentication included" under it."""
    response = client.post("/token", data={"grant_type": "client_credentials"})

    assert response.status_code == 400
    assert response.json()["error"] == "invalid_client"


def test_error_responses_are_never_cached(
    client: TestClient, registered_client: RegisteredClient, settings
) -> None:
    body = registered_client.form(settings, claims={"aud": "https://evil.example.com"})

    response = client.post("/token", data=body)

    assert response.headers["cache-control"] == "no-store"
    assert response.headers["pragma"] == "no-cache"


def test_every_client_identity_failure_looks_identical_on_the_wire(
    client: TestClient, registered_client: RegisteredClient, settings
) -> None:
    """The endpoint must not be usable to enumerate clients or probe key errors."""
    causes = [
        registered_client.form(settings, claims={"iss": "ghost", "sub": "ghost"}),
        registered_client.form(settings, claims={"aud": "https://evil.example.com"}),
        registered_client.form(settings, claims={"sub": "someone-else"}),
        registered_client.form(settings, lifetime_seconds=86_400),
    ]

    bodies = set()
    statuses = set()
    for body in causes:
        response = client.post("/token", data=body)
        statuses.add(response.status_code)
        bodies.add(response.text)

    assert statuses == {400}, f"inconsistent statuses: {statuses}"
    assert len(bodies) == 1, "error bodies differ between causes, which leaks the cause"


def test_replay_over_http_is_refused(
    client: TestClient, registered_client: RegisteredClient, settings
) -> None:
    body = registered_client.form(settings)

    first = client.post("/token", data=body)
    second = client.post("/token", data=body)

    assert first.status_code == 200  # authenticated and issued
    assert second.status_code == 400  # replayed assertion
    assert second.json()["error"] == "invalid_client"


def test_grant_type_is_echoed_in_the_unsupported_error(
    client: TestClient, registered_client: RegisteredClient, settings
) -> None:
    body = registered_client.form(settings, grant_type="urn:example:made-up")

    response = client.post("/token", data=body)

    assert response.status_code == 400
    assert "urn:example:made-up" in response.json()["error_description"]


@pytest.mark.parametrize("method", ["get", "put", "delete", "patch"])
def test_only_post_is_allowed(method: str, client: TestClient) -> None:
    assert getattr(client, method)("/token").status_code == 405


def test_an_rs256_client_can_authenticate(client: TestClient, settings, keystore) -> None:
    """Both advertised client-assertion algorithms must actually work."""
    from sts.app import create_app
    from sts.clients import ClientRegistry
    from sts.replay import JtiCache

    rc = RegisteredClient(client_id="rsa-agent", alg="RS256")
    registry = ClientRegistry.from_mapping({"clients": {rc.client_id: rc.registry_entry()}})
    http = TestClient(
        create_app(settings=settings, keystore=keystore, registry=registry, jti_cache=JtiCache())
    )

    response = http.post("/token", data=rc.form(settings, grant_type="client_credentials"))

    assert response.status_code == 200
    assert response.json()["access_token"]


def test_healthz_reports_the_registry_size(client: TestClient) -> None:
    body = client.get("/healthz").json()
    assert body["registered_clients"] == 1


def test_a_server_with_no_clients_authenticates_nobody(settings, keystore) -> None:
    from sts.app import create_app
    from sts.clients import ClientRegistry
    from sts.replay import JtiCache
    from sts.tokens import TokenStore

    rc = RegisteredClient()
    http = TestClient(
        create_app(
            settings=settings,
            keystore=keystore,
            registry=ClientRegistry.empty(),
            jti_cache=JtiCache(),
            token_store=TokenStore(),
        )
    )

    response = http.post("/token", data=rc.form(settings))

    assert response.status_code == 400
    assert response.json()["error"] == "invalid_client"


def test_assertion_type_must_be_the_rfc7523_urn(
    client: TestClient, registered_client: RegisteredClient, settings
) -> None:
    body = registered_client.form(settings)
    body["client_assertion_type"] = "urn:wrong"

    response = client.post("/token", data=body)

    assert response.status_code == 400
    assert response.json()["error"] == "invalid_client"
    assert CLIENT_ASSERTION_TYPE in response.json()["error_description"]


def test_each_fresh_assertion_from_the_same_client_is_accepted(
    client: TestClient, registered_client: RegisteredClient, settings
) -> None:
    """Distinct jti values must not collide with each other."""
    seen = set()
    for _ in range(5):
        body = registered_client.form(
            settings, grant_type="client_credentials", claims={"jti": str(uuid.uuid4())}
        )
        response = client.post("/token", data=body)
        assert response.status_code == 200
        seen.add(response.json()["access_token"])
    assert len(seen) == 5, "each request must yield a distinct token"
