"""Guards that review 0004 found had no test at all.

Each mutation listed below previously left the whole suite green. These tests
exist to kill exactly those mutations, and each is written so that **only** the
guard it names can make it pass — the earlier versions failed because a fixture
let them pass on a different condition.

Written against ``validate_exchange`` and ``issue_exchanged_token`` directly
rather than over HTTP, because the HTTP fixtures are what masked these in the
first place.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from sts.clients import ClientRegistry
from sts.errors import InvalidScope, InvalidTarget, OAuthError
from sts.exchange import MAX_CHAIN_DEPTH, build_act_chain, validate_exchange
from sts.keystore import KeyStore
from sts.metadata import ACCESS_TOKEN_TYPE
from sts.tokens import (
    TokenStore,
    _sign,
    introspection_response,
    issue_access_token,
    issue_exchanged_token,
)

from ..conftest import RESOURCE, SECOND_RESOURCE, THIRD_RESOURCE, RegisteredClient  # noqa: TID252

pytestmark = pytest.mark.negative


@pytest.fixture
def world(multi_resource_settings):
    return {
        "settings": multi_resource_settings,
        "keystore": KeyStore(alg="ES256", retirement_grace_seconds=3600),
        "store": TokenStore(),
    }


def _registry(**entries) -> ClientRegistry:
    return ClientRegistry.from_mapping({"clients": entries})


def _issue(world, client, scope, audience=RESOURCE, now=None):
    return issue_access_token(
        settings=world["settings"],
        keystore=world["keystore"],
        store=world["store"],
        client=client,
        scope=frozenset(scope),
        audience=audience,
        now=now,
    )


def _validate(world, actor, token, *, registry, **kwargs):
    params = {
        "subject_token": token,
        "subject_token_type": ACCESS_TOKEN_TYPE,
        "actor_token": None,
        "actor_token_type": None,
        "requested_token_type": None,
        "scope": None,
        "resource": SECOND_RESOURCE,
        "audience": None,
    }
    params.update(kwargs)
    return validate_exchange(
        actor=actor,
        settings=world["settings"],
        keystore=world["keystore"],
        store=world["store"],
        registry=registry,
        now=kwargs.pop("now", None) or datetime.now(UTC),
        **params,
    )


# --- guard 1: the subject token's scope is a ceiling --------------------------


def test_scope_cannot_exceed_the_subject_token_even_when_the_actor_may_hold_it(
    world,
) -> None:
    """Mutation killed: `ceiling = subject.scope & actor.allowed_scopes` → `actor.allowed_scopes`.

    The actor is registered for BOTH scopes, so its own registration cannot be
    what refuses this. Only the subject token's narrower scope can.
    """
    agent = RegisteredClient(client_id="agent")
    broad = RegisteredClient(client_id="broad")
    registry = _registry(
        agent=agent.registry_entry(allowed_scopes=["read", "write"], max_delegation_depth=0),
        broad=broad.registry_entry(
            # Deliberately wider than the subject token.
            allowed_scopes=["read", "write"],
            max_delegation_depth=3,
            serves_audiences=[RESOURCE],
        ),
    )
    # The subject token carries `read` only.
    token, _ = _issue(world, registry.get("agent"), ["read"])

    with pytest.raises(InvalidScope, match="exceeds"):
        _validate(world, registry.get("broad"), token, registry=registry, scope="read write")


def test_the_default_scope_on_exchange_is_the_narrowed_set_not_the_actors_full_rights(
    world,
) -> None:
    """Mutation killed: the omitted-scope default taking the actor's full rights."""
    agent = RegisteredClient(client_id="agent")
    broad = RegisteredClient(client_id="broad")
    registry = _registry(
        agent=agent.registry_entry(allowed_scopes=["read", "write"], max_delegation_depth=0),
        broad=broad.registry_entry(
            allowed_scopes=["read", "write"],
            max_delegation_depth=3,
            serves_audiences=[RESOURCE],
        ),
    )
    token, _ = _issue(world, registry.get("agent"), ["read"])

    request = _validate(world, registry.get("broad"), token, registry=registry, scope=None)

    assert request.scope == frozenset({"read"}), "omitting scope widened it"


# --- guard 2: an exchanged token never outlives its subject --------------------


def test_the_lifetime_cap_is_enforced_to_the_second(world) -> None:
    """Mutation killed: removing `min(expires_at, subject.expires_at)`.

    The previous test compared two timestamps taken milliseconds apart, so it
    passed whenever both landed in the same second. Here the exchange happens
    well after issuance, with explicit clocks.
    """
    agent = RegisteredClient(client_id="agent")
    registry = _registry(
        agent=agent.registry_entry(allowed_scopes=["read"], max_delegation_depth=0)
    )
    t0 = datetime.now(UTC)
    _, subject = _issue(world, registry.get("agent"), ["read"], now=t0)

    # Exchange 200 seconds later: a fresh 300s lifetime would run past the
    # subject's expiry, so the cap must bite.
    later = t0 + timedelta(seconds=200)
    _, derived = issue_exchanged_token(
        settings=world["settings"],
        keystore=world["keystore"],
        store=world["store"],
        subject=subject,
        actor_client_id="frontend",
        act_chain=build_act_chain("frontend", None),
        scope=frozenset({"read"}),
        audience=SECOND_RESOURCE,
        now=later,
    )

    assert derived.expires_at == subject.expires_at
    assert later + timedelta(seconds=world["settings"].access_token_ttl_seconds) > (
        subject.expires_at
    ), "the test must actually exercise the cap"


def test_a_token_is_not_dated_before_the_one_it_came_from(world) -> None:
    """The clock was set back two seconds after the subject was issued."""
    agent = RegisteredClient(client_id="agent")
    registry = _registry(
        agent=agent.registry_entry(allowed_scopes=["read"], max_delegation_depth=0)
    )
    _, subject = _issue(world, registry.get("agent"), ["read"])

    _, derived = issue_exchanged_token(
        settings=world["settings"],
        keystore=world["keystore"],
        store=world["store"],
        subject=subject,
        actor_client_id="frontend",
        act_chain=build_act_chain("frontend", None),
        scope=frozenset({"read"}),
        audience=SECOND_RESOURCE,
        now=subject.issued_at - timedelta(seconds=2),
    )

    assert derived.issued_at == subject.issued_at


def test_nothing_is_issued_from_a_token_that_ends_while_the_request_is_served(world) -> None:
    """The subject was live when it was looked up. A token that is over when it
    is issued would still be recorded, and answered with 200."""
    agent = RegisteredClient(client_id="agent")
    registry = _registry(
        agent=agent.registry_entry(allowed_scopes=["read"], max_delegation_depth=0)
    )
    _, subject = _issue(world, registry.get("agent"), ["read"])

    with pytest.raises(OAuthError) as exc_info:
        issue_exchanged_token(
            settings=world["settings"],
            keystore=world["keystore"],
            store=world["store"],
            subject=subject,
            actor_client_id="frontend",
            act_chain=build_act_chain("frontend", None),
            scope=frozenset({"read"}),
            audience=SECOND_RESOURCE,
            now=subject.expires_at,
        )

    assert exc_info.value.error == "invalid_request"
    assert len(world["store"]) == 1


# --- guard 3: the own-token entitlement branch ---------------------------------


def test_a_client_that_serves_nothing_may_still_exchange_its_own_token(world) -> None:
    """Mutation killed: removing the `subject.client_id == actor.client_id` branch.

    The earlier test used a client that also served the audience, so the other
    branch admitted it either way. This client serves nothing at all.
    """
    loner = RegisteredClient(client_id="loner")
    registry = _registry(
        loner=loner.registry_entry(
            allowed_scopes=["read"], max_delegation_depth=3, serves_audiences=[]
        )
    )
    token, _ = _issue(world, registry.get("loner"), ["read"])

    request = _validate(world, registry.get("loner"), token, registry=registry)

    assert request.act_chain == {"sub": "loner"}


# --- guard 4: the actor_token path ----------------------------------------------


def test_a_revoked_actor_token_is_refused(world) -> None:
    """Mutation killed: dropping `is_active_at` on the presented actor token."""
    agent = RegisteredClient(client_id="agent")
    frontend = RegisteredClient(client_id="frontend")
    registry = _registry(
        agent=agent.registry_entry(allowed_scopes=["read"], max_delegation_depth=0),
        frontend=frontend.registry_entry(
            allowed_scopes=["read"], max_delegation_depth=3, serves_audiences=[RESOURCE]
        ),
    )
    subject, _ = _issue(world, registry.get("agent"), ["read"])
    own, own_record = _issue(world, registry.get("frontend"), ["read"], audience=RESOURCE)
    world["store"].revoke(own_record.jti)

    with pytest.raises(OAuthError) as exc_info:
        _validate(
            world,
            registry.get("frontend"),
            subject,
            registry=registry,
            actor_token=own,
            actor_token_type=ACCESS_TOKEN_TYPE,
        )
    assert exc_info.value.reason_code == "actor_token_mismatch"


def test_a_valid_actor_token_for_the_caller_is_accepted(world) -> None:
    """The happy path, which had no test either."""
    agent = RegisteredClient(client_id="agent")
    frontend = RegisteredClient(client_id="frontend")
    registry = _registry(
        agent=agent.registry_entry(allowed_scopes=["read"], max_delegation_depth=0),
        frontend=frontend.registry_entry(
            allowed_scopes=["read"], max_delegation_depth=3, serves_audiences=[RESOURCE]
        ),
    )
    subject, _ = _issue(world, registry.get("agent"), ["read"])
    own, _ = _issue(world, registry.get("frontend"), ["read"], audience=RESOURCE)

    request = _validate(
        world,
        registry.get("frontend"),
        subject,
        registry=registry,
        actor_token=own,
        actor_token_type=ACCESS_TOKEN_TYPE,
    )

    # It is validated and then has no further effect: the actor is the
    # authenticated client either way. Asserted so the no-op is deliberate and
    # visible rather than an accident.
    assert request.act_chain == {"sub": "frontend"}


# --- guard 5: the hard chain ceiling ---------------------------------------------


def test_the_hard_ceiling_bounds_a_registry_that_allows_too_much(world) -> None:
    """Mutation killed: dropping MAX_CHAIN_DEPTH from the min().

    No registered client previously exceeded the ceiling, so the ceiling itself
    was never exercised. This client claims 50 hops.
    """
    agent = RegisteredClient(client_id="agent")
    greedy = RegisteredClient(client_id="greedy")
    registry = _registry(
        agent=agent.registry_entry(allowed_scopes=["read"], max_delegation_depth=0),
        # The holder of the hand-built token below. It has to be a registered
        # client: an exchange is refused when the token's holder is not usable.
        hop0=RegisteredClient(client_id="hop0").registry_entry(allowed_scopes=["read"]),
        greedy=greedy.registry_entry(
            allowed_scopes=["read"],
            max_delegation_depth=50,
            serves_audiences=[RESOURCE, SECOND_RESOURCE, THIRD_RESOURCE],
        ),
    )
    token, subject = _issue(world, registry.get("agent"), ["read"])

    # Hand-build a chain already at the ceiling, as if many hops had happened.
    chain = None
    for i in range(MAX_CHAIN_DEPTH):
        chain = build_act_chain(f"hop{i}", chain)
    _, deep = issue_exchanged_token(
        settings=world["settings"],
        keystore=world["keystore"],
        store=world["store"],
        subject=subject,
        actor_client_id="hop0",
        act_chain=chain,
        scope=frozenset({"read"}),
        audience=RESOURCE,
    )
    # Sign the stored record so it can be presented as a subject token.
    deep_token = _sign(settings=world["settings"], keystore=world["keystore"], record_=deep)

    with pytest.raises(OAuthError) as exc_info:
        _validate(world, registry.get("greedy"), deep_token, registry=registry)
    assert exc_info.value.reason_code == "delegation_too_deep"


# --- guard 6: revocation reaches delegated tokens ----------------------------------


def test_revoking_a_subject_token_withdraws_everything_delegated_from_it(world) -> None:
    """Review 0004, finding 3.

    A delegated token carries no more authority than the token it came from. Until
    this was linked, revoking the root of a chain left every downstream token
    usable — which would make an "auditable chain" one that cannot be withdrawn.
    """
    agent = RegisteredClient(client_id="agent")
    registry = _registry(
        agent=agent.registry_entry(allowed_scopes=["read"], max_delegation_depth=0)
    )
    _, root = _issue(world, registry.get("agent"), ["read"])
    _, hop1 = issue_exchanged_token(
        settings=world["settings"],
        keystore=world["keystore"],
        store=world["store"],
        subject=root,
        actor_client_id="frontend",
        act_chain=build_act_chain("frontend", None),
        scope=frozenset({"read"}),
        audience=SECOND_RESOURCE,
    )
    _, hop2 = issue_exchanged_token(
        settings=world["settings"],
        keystore=world["keystore"],
        store=world["store"],
        subject=hop1,
        actor_client_id="backend",
        act_chain=build_act_chain("backend", hop1.act_chain),
        scope=frozenset({"read"}),
        audience=THIRD_RESOURCE,
    )
    now = datetime.now(UTC)
    store = world["store"]
    assert store.is_active(hop2.jti, now) is True

    store.revoke(root.jti)

    assert store.is_active(root.jti, now) is False
    assert store.is_active(hop1.jti, now) is False, "revocation did not reach hop 1"
    assert store.is_active(hop2.jti, now) is False, "revocation did not reach hop 2"
    for record in (root, hop1, hop2):
        body = introspection_response(record, settings=world["settings"], store=store, now=now)
        assert body == {"active": False}


def test_revoking_a_leaf_does_not_affect_its_ancestors(world) -> None:
    """The cascade runs one way only."""
    agent = RegisteredClient(client_id="agent")
    registry = _registry(
        agent=agent.registry_entry(allowed_scopes=["read"], max_delegation_depth=0)
    )
    _, root = _issue(world, registry.get("agent"), ["read"])
    _, leaf = issue_exchanged_token(
        settings=world["settings"],
        keystore=world["keystore"],
        store=world["store"],
        subject=root,
        actor_client_id="frontend",
        act_chain=build_act_chain("frontend", None),
        scope=frozenset({"read"}),
        audience=SECOND_RESOURCE,
    )
    now = datetime.now(UTC)

    world["store"].revoke(leaf.jti)

    assert world["store"].is_active(leaf.jti, now) is False
    assert world["store"].is_active(root.jti, now) is True


# --- guard 7: the subject cannot act on its own delegated token ---------------------


def test_the_subject_cannot_reappear_as_an_actor_on_its_own_chain(world) -> None:
    """Review 0004, finding 9: "agent acting on behalf of agent"."""
    agent = RegisteredClient(client_id="agent")
    frontend = RegisteredClient(client_id="frontend")
    registry = _registry(
        agent=agent.registry_entry(
            allowed_scopes=["read"],
            max_delegation_depth=3,
            serves_audiences=[SECOND_RESOURCE],
        ),
        frontend=frontend.registry_entry(
            allowed_scopes=["read"], max_delegation_depth=3, serves_audiences=[RESOURCE]
        ),
    )
    _, root = _issue(world, registry.get("agent"), ["read"])
    _, delegated = issue_exchanged_token(
        settings=world["settings"],
        keystore=world["keystore"],
        store=world["store"],
        subject=root,
        actor_client_id="frontend",
        act_chain=build_act_chain("frontend", None),
        scope=frozenset({"read"}),
        audience=SECOND_RESOURCE,
    )
    token = _sign(settings=world["settings"], keystore=world["keystore"], record_=delegated)

    with pytest.raises(OAuthError) as exc_info:
        _validate(world, registry.get("agent"), token, registry=registry, resource=THIRD_RESOURCE)
    assert exc_info.value.reason_code == "delegation_too_deep"


# --- guard 8: the target allowlist and the inactive-actor check -----------------------


def test_a_client_can_be_held_to_a_set_of_downstream_audiences(world) -> None:
    """Review 0004, finding 4, as opt-in tightening."""
    agent = RegisteredClient(client_id="agent")
    narrow = RegisteredClient(client_id="narrow")
    registry = _registry(
        agent=agent.registry_entry(allowed_scopes=["read"], max_delegation_depth=0),
        narrow=narrow.registry_entry(
            allowed_scopes=["read"],
            max_delegation_depth=3,
            serves_audiences=[RESOURCE],
            may_target_audiences=[SECOND_RESOURCE],
        ),
    )
    token, _ = _issue(world, registry.get("agent"), ["read"])

    # The permitted target works.
    assert (
        _validate(
            world, registry.get("narrow"), token, registry=registry, resource=SECOND_RESOURCE
        ).audience
        == SECOND_RESOURCE
    )

    # A configured-but-not-permitted one does not.
    with pytest.raises(InvalidTarget):
        _validate(world, registry.get("narrow"), token, registry=registry, resource=THIRD_RESOURCE)


def test_an_inactive_actor_is_refused_by_the_exchange_itself(world) -> None:
    """Review 0004, finding 8.

    Over HTTP an inactive client never reaches here — authentication rejects it
    first — so the check looked like dead code. It is kept as defence in depth
    for any non-HTTP caller, and is therefore tested where it actually lives.
    """
    agent = RegisteredClient(client_id="agent")
    gone = RegisteredClient(client_id="gone")
    registry = ClientRegistry.from_mapping(
        {
            "clients": {
                "agent": agent.registry_entry(allowed_scopes=["read"], max_delegation_depth=0),
                "gone": gone.registry_entry(
                    allowed_scopes=["read"],
                    max_delegation_depth=3,
                    serves_audiences=[RESOURCE],
                    active=False,
                ),
            }
        }
    )
    token, _ = _issue(world, registry.get("agent"), ["read"])

    with pytest.raises(OAuthError) as exc_info:
        _validate(world, registry.get("gone"), token, registry=registry)
    assert exc_info.value.reason_code == "actor_inactive"


def test_the_generic_jwt_type_is_no_longer_offered_as_a_requested_type(world) -> None:
    """Review 0004, finding 10: it was accepted, then answered `access_token`."""
    agent = RegisteredClient(client_id="agent")
    frontend = RegisteredClient(client_id="frontend")
    registry = _registry(
        agent=agent.registry_entry(allowed_scopes=["read"], max_delegation_depth=0),
        frontend=frontend.registry_entry(
            allowed_scopes=["read"], max_delegation_depth=3, serves_audiences=[RESOURCE]
        ),
    )
    token, _ = _issue(world, registry.get("agent"), ["read"])

    with pytest.raises(OAuthError) as exc_info:
        _validate(
            world,
            registry.get("frontend"),
            token,
            registry=registry,
            requested_token_type="urn:ietf:params:oauth:token-type:jwt",
        )
    assert exc_info.value.reason_code == "requested_token_type_unsupported"


# --- revocation reaches the exchange endpoint, not only introspection ----------
#
# The test above checks the store and introspection, and it passed while a
# revoked chain could still be extended: the exchange looked only at the subject
# token's own record. These go through HTTP, where the defect was.


def _exchange_over_http(chain, actor, subject_token, proof, resource, **extra):
    from sts.config import TOKEN_EXCHANGE_GRANT

    body = actor.form(chain["settings"], grant_type=TOKEN_EXCHANGE_GRANT)
    body.update(
        {
            "subject_token": subject_token,
            "subject_token_type": ACCESS_TOKEN_TYPE,
            "resource": resource,
            "delegation_assertion": proof,
        }
    )
    body.update(extra)
    return chain["http"].post("/token", data=body)


def test_a_token_derived_from_a_revoked_one_cannot_be_exchanged() -> None:
    """Revoking the root must stop the chain growing, not just mark it inactive."""
    from ..chains import build_chain, claims_of  # noqa: TID252

    chain = build_chain()
    root, child, _ = chain["tokens"]
    agent, frontend, backend = (chain["clients"][n] for n in ("agent", "frontend", "backend"))
    settings = chain["settings"]

    def attempt():
        proof = frontend.delegation_assertion(
            settings,
            to="backend",
            subject="agent",
            scope="read",
            parent_hash=claims_of(child)["chain_hash"],
        )
        return _exchange_over_http(chain, backend, child, proof, THIRD_RESOURCE)

    assert attempt().status_code == 200, "the chain must be extensible before revocation"

    revoked = chain["http"].post("/revoke", data={**agent.form(settings), "token": root})
    assert revoked.status_code == 200

    refused = attempt()
    unknown = _exchange_over_http(chain, backend, "not.a.token", "x.y.z", THIRD_RESOURCE)
    assert refused.status_code == 400
    assert "access_token" not in refused.json()
    assert refused.json() == unknown.json(), "a revoked ancestor must look like no token at all"


def test_an_actor_token_derived_from_a_revoked_one_is_refused() -> None:
    """The actor token is the caller's own and unrevoked, but its root is revoked."""
    from ..chains import build_chain  # noqa: TID252

    chain = build_chain()
    root, frontends_own, _ = chain["tokens"]
    agent, frontend = chain["clients"]["agent"], chain["clients"]["frontend"]
    settings = chain["settings"]

    def fresh_subject() -> str:
        body = agent.form(settings, grant_type="client_credentials")
        body["resource"] = RESOURCE
        return chain["http"].post("/token", data=body).json()["access_token"]

    def attempt():
        proof = agent.delegation_assertion(settings, to="frontend", subject="agent", scope="read")
        return _exchange_over_http(
            chain,
            frontend,
            fresh_subject(),
            proof,
            SECOND_RESOURCE,
            actor_token=frontends_own,
            actor_token_type=ACCESS_TOKEN_TYPE,
        )

    assert attempt().status_code == 200, "accepted while its ancestry is live"

    chain["http"].post("/revoke", data={**agent.form(settings), "token": root})

    refused = attempt()
    assert refused.status_code == 400
    assert "access_token" not in refused.json()
