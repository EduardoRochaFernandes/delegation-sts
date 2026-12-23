"""RFC 8693 token exchange: the delegation chain.

These exercise the shape the chain is supposed to have. The attacks on it live in
``tests/negative/test_exchange_attacks.py``.
"""

from __future__ import annotations

import base64
import json

import pytest
from fastapi.testclient import TestClient

from sts.app import create_app
from sts.clients import ClientRegistry
from sts.config import TOKEN_EXCHANGE_GRANT
from sts.exchange import build_act_chain, chain_actors, chain_depth
from sts.metadata import ACCESS_TOKEN_TYPE
from sts.replay import JtiCache
from sts.tokens import TokenStore

from ..conftest import RESOURCE, SECOND_RESOURCE, RegisteredClient  # noqa: TID252

# --- chain primitives ---------------------------------------------------------


def test_a_new_actor_nests_over_the_previous_chain() -> None:
    """RFC 8693 §4.1: the most recent actor is outermost."""
    first = build_act_chain("svc-a", None)
    second = build_act_chain("svc-b", first)

    assert first == {"sub": "svc-a"}
    assert second == {"sub": "svc-b", "act": {"sub": "svc-a"}}
    assert chain_actors(second) == ["svc-b", "svc-a"]
    assert chain_depth(second) == 2


def test_chain_depth_of_nothing_is_zero() -> None:
    assert chain_depth(None) == 0
    assert chain_actors(None) == []


def test_the_whole_history_travels_with_the_token() -> None:
    chain = None
    for name in ("a", "b", "c", "d"):
        chain = build_act_chain(name, chain)

    assert chain_actors(chain) == ["d", "c", "b", "a"]
    assert chain_depth(chain) == 4


# --- the flow ------------------------------------------------------------------


@pytest.fixture
def delegation_setup(multi_resource_settings, keystore):
    """An agent that holds a token, and a service that may act on it.

    ``frontend`` serves RESOURCE, so a token addressed to RESOURCE may be
    exchanged by it — the ordinary delegation shape.
    """
    agent = RegisteredClient(client_id="agent")
    frontend = RegisteredClient(client_id="frontend")
    backend = RegisteredClient(client_id="backend")
    registry = ClientRegistry.from_mapping(
        {
            "clients": {
                "agent": agent.registry_entry(
                    allowed_scopes=["inventory.read", "inventory.write"],
                    max_delegation_depth=0,
                ),
                "frontend": frontend.registry_entry(
                    allowed_scopes=["inventory.read", "inventory.write"],
                    max_delegation_depth=3,
                    serves_audiences=[RESOURCE],
                ),
                "backend": backend.registry_entry(
                    allowed_scopes=["inventory.read"],
                    max_delegation_depth=3,
                    serves_audiences=[SECOND_RESOURCE],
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
    return {"http": http, "agent": agent, "frontend": frontend, "backend": backend}


def _claims_of(token: str) -> dict:
    payload = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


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
    body.update(extra)
    return http.post("/token", data=body)


def test_an_exchange_records_the_actor_and_keeps_the_subject(
    delegation_setup, multi_resource_settings
) -> None:
    http, agent, frontend = (
        delegation_setup["http"],
        delegation_setup["agent"],
        delegation_setup["frontend"],
    )
    subject = _obtain(http, agent, multi_resource_settings)

    response = _exchange(http, frontend, multi_resource_settings, subject)

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["issued_token_type"] == ACCESS_TOKEN_TYPE
    claims = _claims_of(body["access_token"])
    # Delegation, not a fresh token: the subject is preserved...
    assert claims["sub"] == "agent"
    # ...and the actor is named.
    assert claims["act"] == {"sub": "frontend"}
    # client_id is whoever authenticated for this request.
    assert claims["client_id"] == "frontend"
    assert claims["aud"] == SECOND_RESOURCE


def test_a_three_hop_chain_nests_in_order(delegation_setup, multi_resource_settings) -> None:
    http = delegation_setup["http"]
    agent, frontend, backend = (
        delegation_setup["agent"],
        delegation_setup["frontend"],
        delegation_setup["backend"],
    )

    first = _obtain(http, agent, multi_resource_settings)
    second = _exchange(http, frontend, multi_resource_settings, first).json()["access_token"]
    third = _exchange(http, backend, multi_resource_settings, second, resource=RESOURCE).json()[
        "access_token"
    ]

    claims = _claims_of(third)
    assert claims["sub"] == "agent"
    assert claims["act"] == {"sub": "backend", "act": {"sub": "frontend"}}
    assert chain_actors(claims["act"]) == ["backend", "frontend"]


def test_a_client_may_exchange_a_token_issued_to_itself(
    delegation_setup, multi_resource_settings
) -> None:
    """The other entitlement route: you always may act on your own token."""
    http, frontend = delegation_setup["http"], delegation_setup["frontend"]
    own = _obtain(http, frontend, multi_resource_settings)

    response = _exchange(http, frontend, multi_resource_settings, own)

    assert response.status_code == 200
    assert _claims_of(response.json()["access_token"])["act"] == {"sub": "frontend"}


def test_scope_narrows_on_exchange(delegation_setup, multi_resource_settings) -> None:
    http, agent, frontend = (
        delegation_setup["http"],
        delegation_setup["agent"],
        delegation_setup["frontend"],
    )
    subject = _obtain(http, agent, multi_resource_settings)

    response = _exchange(http, frontend, multi_resource_settings, subject, scope="inventory.read")

    assert response.json()["scope"] == "inventory.read"


def test_scope_is_bounded_by_the_acting_clients_registration(
    delegation_setup, multi_resource_settings
) -> None:
    """backend is registered for inventory.read only, so that is its ceiling."""
    http = delegation_setup["http"]
    agent, frontend, backend = (
        delegation_setup["agent"],
        delegation_setup["frontend"],
        delegation_setup["backend"],
    )
    first = _obtain(http, agent, multi_resource_settings)
    second = _exchange(http, frontend, multi_resource_settings, first).json()["access_token"]

    third = _exchange(http, backend, multi_resource_settings, second, resource=RESOURCE)

    assert third.json()["scope"] == "inventory.read"


def test_an_exchanged_token_never_outlives_its_subject(
    delegation_setup, multi_resource_settings
) -> None:
    """A chain must not be a way to extend a credential indefinitely."""
    http, agent, frontend = (
        delegation_setup["http"],
        delegation_setup["agent"],
        delegation_setup["frontend"],
    )
    subject = _obtain(http, agent, multi_resource_settings)
    subject_exp = _claims_of(subject)["exp"]

    exchanged = _exchange(http, frontend, multi_resource_settings, subject).json()["access_token"]

    assert _claims_of(exchanged)["exp"] <= subject_exp


def test_introspection_reports_the_chain(delegation_setup, multi_resource_settings) -> None:
    http, agent, frontend = (
        delegation_setup["http"],
        delegation_setup["agent"],
        delegation_setup["frontend"],
    )
    subject = _obtain(http, agent, multi_resource_settings)
    exchanged = _exchange(http, frontend, multi_resource_settings, subject).json()["access_token"]

    body = http.post(
        "/introspect", data={**frontend.form(multi_resource_settings), "token": exchanged}
    ).json()

    assert body["active"] is True
    assert body["act"] == {"sub": "frontend"}
    assert body["sub"] == "agent"


def test_the_exchanged_token_is_independently_revocable(
    delegation_setup, multi_resource_settings
) -> None:
    http, agent, frontend = (
        delegation_setup["http"],
        delegation_setup["agent"],
        delegation_setup["frontend"],
    )
    subject = _obtain(http, agent, multi_resource_settings)
    exchanged = _exchange(http, frontend, multi_resource_settings, subject).json()["access_token"]

    http.post("/revoke", data={**frontend.form(multi_resource_settings), "token": exchanged})

    assert http.post(
        "/introspect", data={**frontend.form(multi_resource_settings), "token": exchanged}
    ).json() == {"active": False}
    # The subject token is untouched.
    assert (
        http.post(
            "/introspect", data={**agent.form(multi_resource_settings), "token": subject}
        ).json()["active"]
        is True
    )


def test_the_audience_parameter_is_accepted_as_well_as_resource(
    delegation_setup, multi_resource_settings
) -> None:
    """RFC 8693 §2.1 spells the target both ways."""
    http, agent, frontend = (
        delegation_setup["http"],
        delegation_setup["agent"],
        delegation_setup["frontend"],
    )
    subject = _obtain(http, agent, multi_resource_settings)
    body = frontend.form(multi_resource_settings, grant_type=TOKEN_EXCHANGE_GRANT)
    body.update(
        {
            "subject_token": subject,
            "subject_token_type": ACCESS_TOKEN_TYPE,
            "audience": SECOND_RESOURCE,
        }
    )

    response = http.post("/token", data=body)

    assert response.status_code == 200
    assert _claims_of(response.json()["access_token"])["aud"] == SECOND_RESOURCE


# --- the assertion store keeps evidence, and does not fill up for ever ----------


def _stored(raw: str):
    from datetime import UTC, datetime, timedelta

    from sts.delegation import DelegationAssertion

    issued = datetime.now(UTC)
    return DelegationAssertion(
        issued_at=issued,
        expires_at=issued + timedelta(seconds=240),
        jti=raw,
        delegator="agent",
        delegatee="frontend",
        subject="agent",
        scope=frozenset({"read"}),
        max_depth=5,
        parent_hash=None,
        raw=raw,
    )


def test_a_full_assertion_store_discards_only_what_has_expired() -> None:
    from datetime import UTC, datetime, timedelta

    from sts.delegation import AssertionStore

    now = datetime.now(UTC)
    store = AssertionStore(max_entries=2)
    store.record("expired", _stored("a"), retain_until=now - timedelta(seconds=1), now=now)
    store.record("live", _stored("b"), retain_until=now + timedelta(minutes=5), now=now)

    store.record("new", _stored("c"), retain_until=now + timedelta(minutes=5), now=now)

    assert store.get("expired") is None
    assert store.get("live") is not None
    assert store.get("new") is not None


def test_a_store_full_of_live_evidence_refuses_rather_than_forgets() -> None:
    """Dropping live evidence to make room would be the wrong way to fail."""
    from datetime import UTC, datetime, timedelta

    from sts.delegation import AssertionStore
    from sts.replay import ReplayCacheFull

    now = datetime.now(UTC)
    store = AssertionStore(max_entries=1)
    store.record("live", _stored("a"), retain_until=now + timedelta(minutes=5), now=now)

    with pytest.raises(ReplayCacheFull):
        store.record("another", _stored("b"), retain_until=now + timedelta(minutes=5), now=now)
    assert store.get("live") is not None


def test_expired_evidence_is_kept_while_there_is_room() -> None:
    """An audit usually happens after the tokens have expired."""
    from datetime import UTC, datetime, timedelta

    from sts.delegation import AssertionStore

    now = datetime.now(UTC)
    store = AssertionStore(max_entries=10)
    store.record("expired", _stored("a"), retain_until=now - timedelta(hours=1), now=now)
    store.record("later", _stored("b"), retain_until=now + timedelta(minutes=5), now=now)

    assert store.get("expired") is not None
    assert len(store) == 2
