"""Attacks against token issuance, introspection and revocation.

The cross-client cases are the ones that matter most: introspection and
revocation both take a token as input, so without an ownership check they become
a way to read or destroy another client's credentials.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from sts.app import create_app
from sts.clients import ClientRegistry
from sts.config import Settings
from sts.replay import JtiCache
from sts.tokens import TokenStore

from ..conftest import RESOURCE, RegisteredClient, obtain_token  # noqa: TID252

pytestmark = pytest.mark.negative


def _two_client_server(settings, keystore, *, second_may_introspect: bool = False):
    owner = RegisteredClient(client_id="owner")
    other = RegisteredClient(client_id="other")
    registry = ClientRegistry.from_mapping(
        {
            "clients": {
                owner.client_id: owner.registry_entry(allowed_scopes=["inventory.read"]),
                other.client_id: other.registry_entry(
                    allowed_scopes=["inventory.read"],
                    may_introspect=second_may_introspect,
                ),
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
    return http, owner, other


def _issue(http: TestClient, rc: RegisteredClient, settings) -> str:
    response = http.post("/token", data=rc.form(settings, grant_type="client_credentials"))
    assert response.status_code == 200, response.text
    return response.json()["access_token"]


def test_another_client_cannot_introspect_your_token(settings, keystore) -> None:
    """Otherwise introspection is a read oracle over other clients' credentials."""
    http, owner, other = _two_client_server(settings, keystore)
    token = _issue(http, owner, settings)

    body = http.post("/introspect", data={**other.form(settings), "token": token}).json()

    # Indistinguishable from a token that does not exist.
    assert body == {"active": False}


def test_a_resource_server_flagged_for_introspection_can_see_it(settings, keystore) -> None:
    http, owner, other = _two_client_server(settings, keystore, second_may_introspect=True)
    token = _issue(http, owner, settings)

    body = http.post("/introspect", data={**other.form(settings), "token": token}).json()

    assert body["active"] is True
    assert body["client_id"] == owner.client_id


def test_another_client_cannot_revoke_your_token(settings, keystore) -> None:
    """A revocation oracle would be a denial-of-service against other clients."""
    http, owner, other = _two_client_server(settings, keystore)
    token = _issue(http, owner, settings)

    response = http.post("/revoke", data={**other.form(settings), "token": token})

    # 200, because answering differently would confirm the token exists...
    assert response.status_code == 200
    # ...but it must still be usable by its owner.
    body = http.post("/introspect", data={**owner.form(settings), "token": token}).json()
    assert body["active"] is True


def test_a_client_flagged_for_introspection_still_cannot_revoke(settings, keystore) -> None:
    """Reading someone's token state is not permission to destroy it."""
    http, owner, other = _two_client_server(settings, keystore, second_may_introspect=True)
    token = _issue(http, owner, settings)

    http.post("/revoke", data={**other.form(settings), "token": token})

    body = http.post("/introspect", data={**owner.form(settings), "token": token}).json()
    assert body["active"] is True


def test_a_token_signed_by_someone_else_is_not_recognised(
    client: TestClient, registered_client: RegisteredClient, settings
) -> None:
    """A JWT this server did not sign must never introspect as active."""
    forged = registered_client.assertion(
        settings,
        claims={"jti": "forged-jti", "aud": RESOURCE},
        header={"typ": "at+jwt"},
    )

    body = client.post(
        "/introspect", data={**registered_client.form(settings), "token": forged}
    ).json()

    assert body == {"active": False}


def test_a_token_from_a_different_issuer_is_not_recognised(
    client: TestClient, registered_client: RegisteredClient, settings, keystore
) -> None:
    """Signed by this server's key, but claiming another issuer."""
    from joserfc import jwt

    signing = keystore.active()
    foreign = jwt.encode(
        {"alg": signing.alg, "kid": signing.kid, "typ": "at+jwt"},
        {"iss": "https://another-sts.example.com", "jti": "x", "aud": RESOURCE},
        keystore.signing_key(),
    )

    body = client.post(
        "/introspect", data={**registered_client.form(settings), "token": foreign}
    ).json()

    assert body == {"active": False}


def test_scope_cannot_be_widened_through_repetition(
    client: TestClient, registered_client: RegisteredClient, settings
) -> None:
    body = registered_client.form(settings, grant_type="client_credentials")
    body["scope"] = "inventory.read inventory.read admin"

    response = client.post("/token", data=body)

    assert response.status_code == 400
    assert response.json()["error"] == "invalid_scope"


def test_an_exhausted_token_quota_fails_closed_rather_than_issuing_untrackable_tokens(
    settings, keystore, registry, registered_client
) -> None:
    """A token that cannot be recorded could never be revoked."""
    http = TestClient(
        create_app(
            settings=settings,
            keystore=keystore,
            registry=registry,
            jti_cache=JtiCache(),
            token_store=TokenStore(max_tokens=2, max_tokens_per_client=2),
        )
    )

    statuses = [_try_issue(http, registered_client, settings) for _ in range(4)]

    assert statuses[:2] == [200, 200]
    assert 503 in statuses[2:], f"expected the store to fail closed, got {statuses}"


def _try_issue(http: TestClient, rc: RegisteredClient, settings) -> int:
    return http.post("/token", data=rc.form(settings, grant_type="client_credentials")).status_code


def test_one_clients_token_quota_does_not_block_another(settings, keystore) -> None:
    owner = RegisteredClient(client_id="owner")
    other = RegisteredClient(client_id="other")
    registry = ClientRegistry.from_mapping(
        {
            "clients": {
                owner.client_id: owner.registry_entry(allowed_scopes=["inventory.read"]),
                other.client_id: other.registry_entry(allowed_scopes=["inventory.read"]),
            }
        }
    )
    http = TestClient(
        create_app(
            settings=settings,
            keystore=keystore,
            registry=registry,
            jti_cache=JtiCache(),
            token_store=TokenStore(max_tokens=10, max_tokens_per_client=1),
        )
    )

    assert _try_issue(http, owner, settings) == 200
    assert _try_issue(http, owner, settings) == 503
    assert _try_issue(http, other, settings) == 200


@pytest.mark.parametrize("endpoint", ["/introspect", "/revoke", "/evidence"])
@pytest.mark.parametrize("sent", [{}, {"token": ""}, {"tokn": "GENUINE"}])
def test_a_request_that_names_no_token_is_an_error(
    client: TestClient, registered_client: RegisteredClient, settings, endpoint, sent
) -> None:
    """RFC 7009 s2.1 and RFC 7662 s2.1 make ``token`` REQUIRED. A client that
    misspelt it at ``/revoke`` was told 200, and its token went on working."""
    token = obtain_token(client, registered_client, settings)["body"]["access_token"]
    sent = {name: value.replace("GENUINE", token) for name, value in sent.items()}

    response = client.post(endpoint, data={**registered_client.form(settings), **sent})

    assert (response.status_code, response.json()["error"]) == (400, "invalid_request")
    assert response.json()["error_description"] == "token is required"


def test_the_missing_token_is_reported_only_to_a_caller_that_authenticated(
    client: TestClient,
) -> None:
    assert client.post("/revoke", data={}).json()["error"] == "invalid_client"


def test_introspection_does_not_reveal_scope_of_an_expired_token(
    client: TestClient, registered_client: RegisteredClient, keystore, registry
) -> None:
    """An expired token must look exactly like one that never existed."""
    short = Settings(
        issuer="http://localhost:8000",
        resource_audiences=(RESOURCE,),
        access_token_ttl_seconds=1,
        key_retirement_grace_seconds=3600,
    )
    http = TestClient(
        create_app(
            settings=short,
            keystore=keystore,
            registry=registry,
            jti_cache=JtiCache(),
            token_store=TokenStore(),
        )
    )
    token = _issue(http, registered_client, short)

    import time

    time.sleep(1.1)

    body = http.post("/introspect", data={**registered_client.form(short), "token": token}).json()
    assert body == {"active": False}


# --- findings from review 0003 -----------------------------------------------


def test_a_quoted_false_does_not_enable_a_disabled_client() -> None:
    """Review 0003, finding 3: bool("false") is True.

    Coercion meant a registry saying ``"active": "false"`` silently re-enabled a
    client someone meant to switch off, and ``"may_introspect": "false"`` granted
    cross-client introspection.
    """
    from sts.clients import ClientRegistryError

    rc = RegisteredClient()
    for field in ("active", "may_introspect"):
        with pytest.raises(ClientRegistryError, match="not a boolean"):
            ClientRegistry.from_mapping(
                {"clients": {rc.client_id: rc.registry_entry(**{field: "false"})}}
            )


def test_a_registry_scope_containing_whitespace_is_refused() -> None:
    """It would re-split into two scopes once it reached a token."""
    from sts.clients import ClientRegistryError

    rc = RegisteredClient()
    with pytest.raises(ClientRegistryError, match="whitespace"):
        ClientRegistry.from_mapping(
            {"clients": {rc.client_id: rc.registry_entry(allowed_scopes=["orders.read admin"])}}
        )


def test_an_empty_scope_request_is_refused_not_granted_in_full(
    client: TestClient, registered_client: RegisteredClient, settings
) -> None:
    """Review 0003, finding 4.

    RFC 6749 §3.3 allows a default only when the parameter is *omitted*. An empty
    string is a client that computed an empty set; answering with its full
    entitlement is the opposite of what it asked for.
    """
    body = registered_client.form(settings, grant_type="client_credentials")
    body["scope"] = "   "
    response = client.post("/token", data=body)

    assert response.status_code == 400
    assert response.json()["error"] == "invalid_scope"

    # A *literal* empty value cannot be expressed here: FastAPI treats an empty
    # form field as an absent optional, so `scope=` arrives as None and is
    # correctly read as "omitted". The rule is still enforced one layer down,
    # which is where a non-HTTP caller would hit it.
    from sts.errors import InvalidScope
    from sts.tokens import resolve_scope

    with pytest.raises(InvalidScope, match="supplied but empty"):
        resolve_scope(registered_client.to_client(allowed_scopes=["a"]), "")


def test_the_issuer_cannot_be_configured_as_a_resource_audience() -> None:
    """Otherwise an access token and a client assertion could share an audience."""
    from pydantic import ValidationError

    for reserved in (
        "http://localhost:8000",
        "http://localhost:8000/token",
        "http://localhost:8000/jwks.json",
    ):
        with pytest.raises(ValidationError, match="own identifier"):
            Settings(issuer="http://localhost:8000", resource_audiences=(reserved,))


def test_a_capacity_limit_is_503_not_500(settings, keystore, registry, registered_client) -> None:
    """Review 0003, finding 8: a client exhausting its own quota is not a server fault."""
    http = TestClient(
        create_app(
            settings=settings,
            keystore=keystore,
            registry=registry,
            jti_cache=JtiCache(),
            token_store=TokenStore(max_tokens=1, max_tokens_per_client=1),
        )
    )

    assert _try_issue(http, registered_client, settings) == 200
    response = http.post(
        "/token", data=registered_client.form(settings, grant_type="client_credentials")
    )

    assert response.status_code == 503
    assert response.json()["error"] == "temporarily_unavailable"
    assert response.headers["retry-after"]


def test_an_unknown_token_type_hint_is_ignored_not_refused(
    client: TestClient, registered_client: RegisteredClient, settings
) -> None:
    """RFC 7009 §2.1: the hint is a hint. A client that always sends
    ``refresh_token`` must still be able to revoke its access token."""
    token = _issue(client, registered_client, settings)

    response = client.post(
        "/revoke",
        data={
            **registered_client.form(settings),
            "token": token,
            "token_type_hint": "refresh_token",
        },
    )

    assert response.status_code == 200
    body = client.post(
        "/introspect", data={**registered_client.form(settings), "token": token}
    ).json()
    assert body == {"active": False}, "the hint prevented a legitimate revocation"
