"""Attacks against RFC 8693 token exchange.

The central question is **who may act on a token they were handed**. Allowing any
authenticated client to exchange any valid token is a confused deputy: a client
could turn someone else's token into authority for itself. RFC 8693 says nothing
about this, so the rule is ours and is tested here.
"""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from joserfc import jwt as jose
from joserfc.jwk import ECKey

from sts.app import create_app
from sts.clients import ClientRegistry
from sts.config import TOKEN_EXCHANGE_GRANT
from sts.exchange import chain_actors, chain_depth
from sts.metadata import ACCESS_TOKEN_TYPE
from sts.replay import JtiCache
from sts.tokens import ACCESS_TOKEN_TYP, TokenStore

from ..conftest import (  # noqa: TID252
    RESOURCE,
    SECOND_RESOURCE,
    THIRD_RESOURCE,
    RegisteredClient,
)

pytestmark = pytest.mark.negative

JWT_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:jwt"  # noqa: S105


def _claims_of(token: str) -> dict:
    payload = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


@pytest.fixture
def estate(multi_resource_settings, keystore):
    """An agent, a legitimate delegate, an outsider, and a cycle partner."""
    clients = {
        "agent": RegisteredClient(client_id="agent"),
        "frontend": RegisteredClient(client_id="frontend"),
        "outsider": RegisteredClient(client_id="outsider"),
        "partner": RegisteredClient(client_id="partner"),
        "noDelegate": RegisteredClient(client_id="noDelegate"),
        "disabled": RegisteredClient(client_id="disabled"),
    }
    registry = ClientRegistry.from_mapping(
        {
            "clients": {
                "agent": clients["agent"].registry_entry(
                    allowed_scopes=["inventory.read", "inventory.write"],
                    max_delegation_depth=0,
                ),
                "frontend": clients["frontend"].registry_entry(
                    allowed_scopes=["inventory.read", "inventory.write"],
                    max_delegation_depth=2,
                    serves_audiences=[RESOURCE],
                ),
                # Authenticated, but serves nothing: must not be able to act on
                # a token it was handed.
                "outsider": clients["outsider"].registry_entry(
                    allowed_scopes=["inventory.read", "inventory.write"],
                    max_delegation_depth=3,
                    serves_audiences=[],
                ),
                "partner": clients["partner"].registry_entry(
                    allowed_scopes=["inventory.read"],
                    max_delegation_depth=3,
                    serves_audiences=[SECOND_RESOURCE],
                ),
                "noDelegate": clients["noDelegate"].registry_entry(
                    allowed_scopes=["inventory.read"],
                    max_delegation_depth=0,
                    serves_audiences=[RESOURCE],
                ),
                "disabled": clients["disabled"].registry_entry(
                    allowed_scopes=["inventory.read"],
                    max_delegation_depth=2,
                    serves_audiences=[RESOURCE],
                    active=False,
                ),
            }
        }
    )
    http = TestClient(
        create_app(
            settings=multi_resource_settings,
            keystore=keystore,
            registry=registry,
            jti_cache=JtiCache(),
            token_store=TokenStore(),
        )
    )
    return {"http": http, **clients}


def _obtain(http, rc, settings, resource=RESOURCE) -> str:
    body = rc.form(settings, grant_type="client_credentials")
    body["resource"] = resource
    response = http.post("/token", data=body)
    assert response.status_code == 200, response.text
    return response.json()["access_token"]


def _exchange(http, rc, settings, subject, *, resource=SECOND_RESOURCE, **extra):
    body = rc.form(settings, grant_type=TOKEN_EXCHANGE_GRANT)
    body.update(
        {
            "subject_token": subject,
            "subject_token_type": ACCESS_TOKEN_TYPE,
            "resource": resource,
        }
    )
    for key, value in extra.items():
        if value is None:
            body.pop(key, None)
        else:
            body[key] = value
    return http.post("/token", data=body)


# --- entitlement ---------------------------------------------------------------


def test_a_client_that_serves_nothing_cannot_act_on_a_handed_token(
    estate, multi_resource_settings
) -> None:
    """The confused deputy. `outsider` is authenticated and has generous scopes,
    but the token was not issued to it and it serves no audience."""
    http = estate["http"]
    subject = _obtain(http, estate["agent"], multi_resource_settings)

    response = _exchange(http, estate["outsider"], multi_resource_settings, subject)

    assert response.status_code == 400
    assert response.json()["error"] == "invalid_request"


def test_refusal_is_indistinguishable_from_an_invalid_token(
    estate, multi_resource_settings
) -> None:
    """Otherwise exchange becomes an oracle for which tokens exist."""
    http = estate["http"]
    subject = _obtain(http, estate["agent"], multi_resource_settings)

    not_permitted = _exchange(http, estate["outsider"], multi_resource_settings, subject)
    nonsense = _exchange(http, estate["outsider"], multi_resource_settings, "not.a.token")

    assert not_permitted.status_code == nonsense.status_code
    assert not_permitted.text == nonsense.text


def test_serving_a_different_audience_is_not_enough(estate, multi_resource_settings) -> None:
    """`partner` serves the orders API, so it may not act on an inventory token."""
    http = estate["http"]
    subject = _obtain(http, estate["agent"], multi_resource_settings, resource=RESOURCE)

    response = _exchange(
        http, estate["partner"], multi_resource_settings, subject, resource=RESOURCE
    )

    assert response.status_code == 400
    assert response.json()["error"] == "invalid_request"


def test_a_client_with_no_delegation_allowance_cannot_exchange(
    estate, multi_resource_settings
) -> None:
    http = estate["http"]
    subject = _obtain(http, estate["agent"], multi_resource_settings)

    response = _exchange(http, estate["noDelegate"], multi_resource_settings, subject)

    assert response.status_code == 400


def test_a_disabled_client_cannot_exchange(estate, multi_resource_settings) -> None:
    """It cannot authenticate either; this asserts the exchange path too."""
    http = estate["http"]
    subject = _obtain(http, estate["agent"], multi_resource_settings)

    response = _exchange(http, estate["disabled"], multi_resource_settings, subject)

    assert response.status_code == 400
    assert response.json()["error"] == "invalid_client"


# --- the chain itself -----------------------------------------------------------


@pytest.fixture
def chain_estate(multi_resource_settings, keystore):
    """Services that each serve a different resource, so a long chain can be
    built without any client repeating -- which is what lets the cycle rule and
    the depth rule be tested in isolation.

    Before this existed, the cycle test passed because of the depth limit and the
    depth test asserted nothing at all: removing either check left both green.
    """
    agent = RegisteredClient(client_id="agent")
    a = RegisteredClient(client_id="svcA")
    b = RegisteredClient(client_id="svcB")
    shallow = RegisteredClient(client_id="svcShallow")
    registry = ClientRegistry.from_mapping(
        {
            "clients": {
                "agent": agent.registry_entry(
                    allowed_scopes=["inventory.read"], max_delegation_depth=0
                ),
                "svcA": a.registry_entry(
                    allowed_scopes=["inventory.read"],
                    max_delegation_depth=5,
                    serves_audiences=[RESOURCE],
                ),
                "svcB": b.registry_entry(
                    allowed_scopes=["inventory.read"],
                    max_delegation_depth=5,
                    serves_audiences=[SECOND_RESOURCE],
                ),
                # Generous scopes, but only two hops allowed.
                "svcShallow": shallow.registry_entry(
                    allowed_scopes=["inventory.read"],
                    max_delegation_depth=2,
                    serves_audiences=[THIRD_RESOURCE],
                ),
            }
        }
    )
    http = TestClient(
        create_app(
            settings=multi_resource_settings,
            keystore=keystore,
            registry=registry,
            jti_cache=JtiCache(),
            token_store=TokenStore(),
        )
    )
    return {"http": http, "agent": agent, "svcA": a, "svcB": b, "svcShallow": shallow}


def test_a_client_cannot_appear_twice_in_one_chain(chain_estate, multi_resource_settings) -> None:
    """Isolated from the depth rule: svcA allows 5 hops, so only the cycle rule
    can refuse hop 3.

    A cycle would let two services pass a token back and forth, extending its
    reach indefinitely while each hop looks legitimate on its own.
    """
    http = chain_estate["http"]
    t1 = _obtain(http, chain_estate["agent"], multi_resource_settings, resource=RESOURCE)
    t2 = _exchange(
        http, chain_estate["svcA"], multi_resource_settings, t1, resource=SECOND_RESOURCE
    ).json()["access_token"]
    t3 = _exchange(
        http, chain_estate["svcB"], multi_resource_settings, t2, resource=RESOURCE
    ).json()["access_token"]
    assert chain_actors(_claims_of(t3)["act"]) == ["svcB", "svcA"]

    # svcA again: depth would be 3, well inside its allowance of 5.
    again = _exchange(
        http, chain_estate["svcA"], multi_resource_settings, t3, resource=SECOND_RESOURCE
    )

    assert again.status_code == 400, "a cycle was permitted"
    assert again.json()["error"] == "invalid_request"


def test_the_chain_depth_limit_is_enforced(chain_estate, multi_resource_settings) -> None:
    """Isolated from the cycle rule: every actor in this chain is distinct, so
    only the depth limit can refuse the last hop."""
    http = chain_estate["http"]
    t1 = _obtain(http, chain_estate["agent"], multi_resource_settings, resource=RESOURCE)
    t2 = _exchange(
        http, chain_estate["svcA"], multi_resource_settings, t1, resource=SECOND_RESOURCE
    ).json()["access_token"]
    t3 = _exchange(
        http, chain_estate["svcB"], multi_resource_settings, t2, resource=THIRD_RESOURCE
    ).json()["access_token"]
    assert chain_depth(_claims_of(t3)["act"]) == 2

    # svcShallow is a new actor, so no cycle -- but it allows only 2 hops and
    # this would be the third.
    too_deep = _exchange(
        http, chain_estate["svcShallow"], multi_resource_settings, t3, resource=RESOURCE
    )

    assert too_deep.status_code == 400, "the depth limit was not enforced"
    assert too_deep.json()["error"] == "invalid_request"


def test_an_exchanged_token_cannot_regain_scope(estate, multi_resource_settings) -> None:
    """Scope narrows at every hop and is never re-added."""
    http = estate["http"]
    first = _obtain(http, estate["agent"], multi_resource_settings)
    narrowed = _exchange(
        http, estate["frontend"], multi_resource_settings, first, scope="inventory.read"
    ).json()["access_token"]
    assert _claims_of(narrowed)["scope"] == "inventory.read"

    widened = _exchange(
        http,
        estate["partner"],
        multi_resource_settings,
        narrowed,
        resource=RESOURCE,
        scope="inventory.read inventory.write",
    )

    assert widened.status_code == 400
    assert widened.json()["error"] == "invalid_scope"


def test_scope_cannot_exceed_the_acting_clients_registration(
    estate, multi_resource_settings
) -> None:
    """partner is registered for inventory.read only."""
    http = estate["http"]
    first = _obtain(http, estate["agent"], multi_resource_settings)
    second = _exchange(http, estate["frontend"], multi_resource_settings, first).json()[
        "access_token"
    ]

    response = _exchange(
        http,
        estate["partner"],
        multi_resource_settings,
        second,
        resource=RESOURCE,
        scope="inventory.write",
    )

    assert response.status_code == 400
    assert response.json()["error"] == "invalid_scope"


# --- subject and actor tokens -----------------------------------------------------


def test_a_revoked_subject_token_cannot_be_exchanged(estate, multi_resource_settings) -> None:
    http = estate["http"]
    subject = _obtain(http, estate["agent"], multi_resource_settings)
    http.post("/revoke", data={**estate["agent"].form(multi_resource_settings), "token": subject})

    response = _exchange(http, estate["frontend"], multi_resource_settings, subject)

    assert response.status_code == 400
    assert response.json()["error"] == "invalid_request"


def test_a_client_assertion_cannot_be_used_as_a_subject_token(
    estate, multi_resource_settings
) -> None:
    """Cross-JWT confusion: an assertion is signed by the *client*, not the STS."""
    http = estate["http"]
    assertion = estate["agent"].assertion(multi_resource_settings)

    response = _exchange(http, estate["frontend"], multi_resource_settings, assertion)

    assert response.status_code == 400
    assert response.json()["error"] == "invalid_request"


def test_a_forged_subject_token_carrying_a_real_jti_is_refused(
    estate, multi_resource_settings, keystore
) -> None:
    """Mutation-resistant: the jti IS in the store, so only verification can reject."""
    http = estate["http"]
    genuine = _obtain(http, estate["agent"], multi_resource_settings)
    real_jti = _claims_of(genuine)["jti"]

    attacker_key = ECKey.generate_key("P-256", auto_kid=True)
    now = datetime.now(UTC)
    forged = jose.encode(
        {"alg": "ES256", "kid": attacker_key.thumbprint(), "typ": ACCESS_TOKEN_TYP},
        {
            "iss": multi_resource_settings.issuer,
            "sub": "agent",
            "aud": RESOURCE,
            "client_id": "agent",
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(seconds=300)).timestamp()),
            "jti": real_jti,
            "scope": "inventory.read inventory.write",
        },
        attacker_key,
    )

    response = _exchange(http, estate["frontend"], multi_resource_settings, forged)

    assert response.status_code == 400
    assert response.json()["error"] == "invalid_request"


def test_an_actor_token_naming_another_client_is_refused(estate, multi_resource_settings) -> None:
    """Otherwise a client could nominate someone else as the actor."""
    http = estate["http"]
    subject = _obtain(http, estate["agent"], multi_resource_settings)
    someone_elses = _obtain(
        http, estate["partner"], multi_resource_settings, resource=SECOND_RESOURCE
    )

    response = _exchange(
        http,
        estate["frontend"],
        multi_resource_settings,
        subject,
        actor_token=someone_elses,
        actor_token_type=ACCESS_TOKEN_TYPE,
    )

    assert response.status_code == 400
    assert response.json()["error"] == "invalid_request"


def test_an_actor_token_without_its_type_is_refused(estate, multi_resource_settings) -> None:
    """RFC 8693 §2.1: actor_token_type is required when actor_token is present."""
    http = estate["http"]
    subject = _obtain(http, estate["agent"], multi_resource_settings)
    own = _obtain(http, estate["frontend"], multi_resource_settings)

    response = _exchange(
        http, estate["frontend"], multi_resource_settings, subject, actor_token=own
    )

    assert response.status_code == 400
    assert response.json()["error"] == "invalid_request"


# --- request shape ------------------------------------------------------------------


def test_the_subject_token_type_is_required(estate, multi_resource_settings) -> None:
    http = estate["http"]
    subject = _obtain(http, estate["agent"], multi_resource_settings)

    response = _exchange(
        http, estate["frontend"], multi_resource_settings, subject, subject_token_type=None
    )

    assert response.status_code == 400
    assert response.json()["error"] == "invalid_request"


@pytest.mark.parametrize(
    "bad_type",
    [
        "urn:ietf:params:oauth:token-type:refresh_token",
        "urn:ietf:params:oauth:token-type:id_token",
        "urn:ietf:params:oauth:token-type:saml2",
        "nonsense",
    ],
)
def test_unsupported_subject_token_types_are_refused(
    bad_type, estate, multi_resource_settings
) -> None:
    http = estate["http"]
    subject = _obtain(http, estate["agent"], multi_resource_settings)

    response = _exchange(
        http, estate["frontend"], multi_resource_settings, subject, subject_token_type=bad_type
    )

    assert response.status_code == 400
    assert response.json()["error"] == "invalid_request"


def test_an_unsupported_requested_token_type_is_refused(estate, multi_resource_settings) -> None:
    """ADR 0005: this server issues delegated access tokens only."""
    http = estate["http"]
    subject = _obtain(http, estate["agent"], multi_resource_settings)

    response = _exchange(
        http,
        estate["frontend"],
        multi_resource_settings,
        subject,
        requested_token_type="urn:ietf:params:oauth:token-type:saml2",
    )

    assert response.status_code == 400
    assert response.json()["error"] == "invalid_request"


def test_an_exchange_must_name_its_target(estate, multi_resource_settings) -> None:
    """The subject token's audience is not silently reused."""
    http = estate["http"]
    subject = _obtain(http, estate["agent"], multi_resource_settings)

    response = _exchange(http, estate["frontend"], multi_resource_settings, subject, resource=None)

    assert response.status_code == 400
    assert response.json()["error"] == "invalid_target"


def test_a_contradictory_resource_and_audience_is_refused(estate, multi_resource_settings) -> None:
    http = estate["http"]
    subject = _obtain(http, estate["agent"], multi_resource_settings)

    response = _exchange(
        http,
        estate["frontend"],
        multi_resource_settings,
        subject,
        audience=RESOURCE,
        resource=SECOND_RESOURCE,
    )

    assert response.status_code == 400
    assert response.json()["error"] == "invalid_target"


def test_an_unknown_target_is_refused(estate, multi_resource_settings) -> None:
    http = estate["http"]
    subject = _obtain(http, estate["agent"], multi_resource_settings)

    response = _exchange(
        http,
        estate["frontend"],
        multi_resource_settings,
        subject,
        resource="https://evil.example.com",
    )

    assert response.status_code == 400
    assert response.json()["error"] == "invalid_target"


def test_exchange_requires_authentication(estate, multi_resource_settings) -> None:
    http = estate["http"]
    subject = _obtain(http, estate["agent"], multi_resource_settings)

    response = http.post(
        "/token",
        data={
            "grant_type": TOKEN_EXCHANGE_GRANT,
            "subject_token": subject,
            "subject_token_type": ACCESS_TOKEN_TYPE,
            "resource": SECOND_RESOURCE,
        },
    )

    assert response.status_code == 400
    assert response.json()["error"] == "invalid_request"
    assert "access_token" not in response.text
