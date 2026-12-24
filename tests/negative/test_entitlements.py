"""Limits that a hands-on evaluation found declared and not built.

Each was in the threat model as a gap, and each was reproduced against a
running server:

* any registered client could ask for a token for any configured resource;
* a client allowed to introspect could introspect everything, for every
  resource;
* a first-hop assertion could be spent on any token its delegator held;
* a delegator could not say where its authority might be taken;
* a registration never ended.

``docs/reviews/0007-after-publication.md`` has the account, and ADR 0012 and
0013 the decisions.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient

from sts.app import create_app
from sts.clients import ClientRegistry
from sts.config import TOKEN_EXCHANGE_GRANT, Settings
from sts.delegation import AssertionStore
from sts.evidence import build_bundle, trusted_keys_from_registry
from sts.keystore import KeyStore
from sts.metadata import ACCESS_TOKEN_TYPE
from sts.tokens import TokenStore
from verifier.verify_chain import verify_bundle

from ..chains import claims_of  # noqa: TID252
from ..conftest import RESOURCE, SECOND_RESOURCE, THIRD_RESOURCE, RegisteredClient  # noqa: TID252

pytestmark = pytest.mark.negative

R1, R2, R3 = RESOURCE, SECOND_RESOURCE, THIRD_RESOURCE


class World:
    """A server with an agent and two services, whose registry entries and
    settings a test can adjust one at a time."""

    DEFAULTS: dict[str, dict[str, Any]] = {
        "agent": {"max_delegation_depth": 0},
        "frontend": {"max_delegation_depth": 4, "serves_audiences": [R1]},
        "backend": {"max_delegation_depth": 4, "serves_audiences": [R2]},
        "other": {"max_delegation_depth": 4, "serves_audiences": [R3]},
    }

    def __init__(self, settings: dict[str, Any] | None = None, **entries: dict[str, Any]) -> None:
        self.parties = {name: RegisteredClient(client_id=name) for name in self.DEFAULTS}
        self.keystore = KeyStore()
        self.tokens, self.assertions = TokenStore(), AssertionStore()
        self._open(settings, entries)

    def _open(self, settings: dict[str, Any] | None, entries: dict[str, dict[str, Any]]) -> None:
        self.settings = Settings(
            issuer="http://localhost:8000",
            resource_audiences=(R1, R2, R3),
            **(settings or {}),
        )
        self.registry = ClientRegistry.from_mapping(
            {
                "clients": {
                    name: self.parties[name].registry_entry(
                        allowed_scopes=["read", "write"], **(base | entries.get(name, {}))
                    )
                    for name, base in self.DEFAULTS.items()
                }
            }
        )
        self.http = TestClient(
            create_app(
                settings=self.settings,
                keystore=self.keystore,
                registry=self.registry,
                token_store=self.tokens,
                assertion_store=self.assertions,
            )
        )

    def restarted_with(
        self, settings: dict[str, Any] | None = None, **entries: dict[str, Any]
    ) -> World:
        """The same clients, keys and tokens under a changed registry: what a
        deployment looks like after someone edits the file. (A real restart
        loses the keys and the tokens; here they are kept so that a test can
        ask what an already-issued token is still good for.)"""
        again = World.__new__(World)
        again.parties, again.keystore = self.parties, self.keystore
        again.tokens, again.assertions = self.tokens, self.assertions
        again._open(settings, entries)
        return again

    def request(self, who: str, resource: str = R1):
        body = self.parties[who].form(self.settings, grant_type="client_credentials")
        body["resource"] = resource
        return self.http.post("/token", data=body)

    def token(self, who: str, resource: str = R1) -> str:
        response = self.request(who, resource)
        assert response.status_code == 200, response.text
        return response.json()["access_token"]

    def sign(self, who: str, *, to: str, token: str, **grant: Any) -> str:
        """A hop assertion from ``who`` for the chain ``token`` belongs to."""
        claims = claims_of(token)
        return self.parties[who].delegation_assertion(
            self.settings,
            to=to,
            subject=claims["sub"],
            scope=grant.pop("scope", "read"),
            parent_hash=claims.get("chain_hash"),
            **grant,
        )

    def exchange(self, who: str, token: str, proof: str, resource: str = R2):
        body = self.parties[who].form(self.settings, grant_type=TOKEN_EXCHANGE_GRANT)
        body.update(
            {
                "subject_token": token,
                "subject_token_type": ACCESS_TOKEN_TYPE,
                "resource": resource,
                "delegation_assertion": proof,
            }
        )
        return self.http.post("/token", data=body)

    def introspect(self, who: str, token: str) -> dict[str, Any]:
        body = self.parties[who].form(self.settings) | {"token": token}
        return self.http.post("/introspect", data=body).json()

    def evidence(self, who: str, token: str):
        body = self.parties[who].form(self.settings) | {"token": token}
        return self.http.post("/evidence", data=body)


# --- which resources a client may ask a token for ------------------------------------


def test_by_default_a_client_may_still_ask_for_any_configured_resource() -> None:
    """The behaviour before the list existed, so an existing registry keeps
    working. It is the gap, kept as a default and said to be one."""
    world = World()

    for resource in (R1, R2, R3):
        assert world.request("agent", resource).status_code == 200


def test_a_client_can_be_held_to_the_resources_it_may_ask_for() -> None:
    world = World(agent={"may_request_audiences": [R1]})

    assert world.request("agent", R1).status_code == 200
    for resource in (R2, R3):
        refused = world.request("agent", resource)
        assert refused.status_code == 400
        assert refused.json()["error"] == "invalid_target"

    # Nobody else's limit: the list is per client.
    assert world.request("frontend", R3).status_code == 200


def test_an_empty_list_means_none_and_an_absent_one_means_nobody_decided() -> None:
    """They used to mean the same, which left no way to write "this service
    never asks for a token of its own" short of the deployment-wide switch."""
    world = World(frontend={"may_request_audiences": []}, backend={"may_target_audiences": []})

    assert world.request("frontend", R1).status_code == 400
    assert world.request("agent", R1).status_code == 200

    root = world.token("agent")
    first = world.exchange("frontend", root, world.sign("agent", to="frontend", token=root), R2)
    assert first.status_code == 200, first.text
    onward = first.json()["access_token"]
    for resource in (R1, R2, R3):
        refused = world.exchange(
            "backend", onward, world.sign("frontend", to="backend", token=onward), resource
        )
        assert refused.status_code == 400
        assert refused.json()["error"] == "invalid_target"


def test_a_resource_a_client_may_not_have_looks_like_one_that_does_not_exist() -> None:
    """Otherwise the refusal is a list of the deployment's resources."""
    world = World(agent={"may_request_audiences": [R1]})

    not_allowed = world.request("agent", R2).json()
    no_such_thing = world.request("agent", "https://api.example.com/nothing").json()

    assert not_allowed == no_such_thing


def test_in_strict_mode_a_client_with_no_list_gets_nothing() -> None:
    """The registry becomes an allow-list: unwritten means none, not any."""
    world = World(
        {"require_audience_entitlements": True},
        frontend={"may_request_audiences": [R1], "may_target_audiences": [R2]},
    )

    assert world.request("agent", R1).status_code == 400
    assert world.request("frontend", R1).status_code == 200
    assert world.request("frontend", R2).status_code == 400


def test_in_strict_mode_an_exchange_needs_a_target_list_too() -> None:
    world = World(
        {"require_audience_entitlements": True},
        agent={"may_request_audiences": [R1]},
        frontend={"may_target_audiences": [R2]},
        backend={},
    )
    root = world.token("agent")

    allowed = world.exchange("frontend", root, world.sign("agent", to="frontend", token=root), R2)
    assert allowed.status_code == 200, allowed.text

    # `backend` serves R2 and may be delegated to, and has no target list.
    onward = allowed.json()["access_token"]
    refused = world.exchange(
        "backend", onward, world.sign("frontend", to="backend", token=onward), R3
    )
    assert refused.status_code == 400
    assert refused.json()["error"] == "invalid_target"


# --- whose tokens a client may look up ---------------------------------------------


def test_a_resource_server_can_look_up_the_tokens_presented_to_it_and_no_others() -> None:
    """`may_introspect` is all or nothing. This is the part a resource server
    needs: the tokens addressed to the resource it is."""
    world = World(frontend={"may_introspect_audiences": [R1]})
    to_frontend = world.token("agent", R1)
    to_backend = world.token("agent", R2)

    seen = world.introspect("frontend", to_frontend)
    assert seen["active"] is True
    assert seen["client_id"] == "agent"

    assert world.introspect("frontend", to_backend) == {"active": False}
    # And a client with no such right sees neither.
    assert world.introspect("backend", to_frontend) == {"active": False}


def test_the_same_rule_decides_who_may_export_evidence() -> None:
    world = World(frontend={"may_introspect_audiences": [R1]})
    to_frontend = world.token("agent", R1)
    to_backend = world.token("agent", R2)

    assert world.evidence("frontend", to_frontend).status_code == 200
    refused = world.evidence("frontend", to_backend)
    unknown = world.evidence("frontend", "not-a-token")

    assert refused.status_code == unknown.status_code
    assert refused.json() == unknown.json()


def test_looking_a_token_up_is_not_being_able_to_revoke_it() -> None:
    world = World(frontend={"may_introspect_audiences": [R1]})
    token = world.token("agent", R1)

    body = world.parties["frontend"].form(world.settings) | {"token": token}
    assert world.http.post("/revoke", data=body).status_code == 200

    assert world.introspect("agent", token)["active"] is True


# --- a registration that ends ---------------------------------------------------------


def _ends(delta: timedelta) -> str:
    return (datetime.now(UTC) + delta).isoformat()


def test_a_client_past_its_end_date_cannot_authenticate() -> None:
    world = World(agent={"valid_until": _ends(timedelta(seconds=-1))})

    refused = world.request("agent")
    unknown = world.http.post(
        "/token",
        data=RegisteredClient(client_id="nobody").form(world.settings) | {"resource": R1},
    )

    assert refused.status_code == 400
    assert refused.json()["error"] == "invalid_client"
    # The same answer as for a client that was never registered.
    assert refused.json() == unknown.json()


def test_a_client_before_its_end_date_is_unaffected() -> None:
    world = World(agent={"valid_until": _ends(timedelta(days=30))})

    assert world.request("agent").status_code == 200


def test_a_delegator_past_its_end_date_can_no_longer_delegate() -> None:
    """Its signature is still valid as a signature. It no longer speaks for an
    identity anyone is answering for."""
    from sts.delegation import InvalidDelegation, verify_delegation_assertion

    ends = datetime.now(UTC) + timedelta(hours=1)
    world = World(agent={"valid_until": ends.isoformat()})
    root = world.token("agent")

    def check(at: datetime):
        proof = world.parties["agent"].delegation_assertion(
            world.settings, to="frontend", subject="agent", scope="read", now=at
        )
        return verify_delegation_assertion(
            assertion=proof,
            expected_delegator="agent",
            expected_delegatee="frontend",
            expected_subject="agent",
            expected_parent_hash=None,
            expected_token_jti=claims_of(root)["jti"],
            target=R2,
            registry=world.registry,
            settings=world.settings,
            now=at,
        )

    assert check(ends - timedelta(minutes=5)).delegator == "agent"
    with pytest.raises(InvalidDelegation) as refused:
        check(ends + timedelta(minutes=5))
    assert refused.value.reason_code == "delegation_delegator_unknown"


# --- an assertion for one token --------------------------------------------------------


def test_a_first_hop_assertion_without_a_token_can_be_spent_on_another_token() -> None:
    """The gap, pinned as it stands for a delegator that does not use the new
    member: "the beginning of a chain" is shared by every token it holds."""
    world = World()
    meant, another = world.token("agent"), world.token("agent")
    proof = world.sign("agent", to="frontend", token=meant)

    assert world.exchange("frontend", another, proof).status_code == 200


def test_a_first_hop_assertion_that_names_its_token_works_only_on_that_token() -> None:
    world = World()
    meant, another = world.token("agent"), world.token("agent")
    proof = world.sign("agent", to="frontend", token=meant, token_jti=claims_of(meant)["jti"])

    refused = world.exchange("frontend", another, proof)
    assert refused.status_code == 400
    assert refused.json()["error"] == "invalid_request"

    # A refusal does not spend it, so it still works where it was meant to.
    assert world.exchange("frontend", meant, proof).status_code == 200


@pytest.mark.parametrize("value", ["", 7, ["a"], {"jti": "x"}, True])
def test_a_token_binding_that_is_not_an_identifier_is_refused(value) -> None:
    world = World()
    root = world.token("agent")

    refused = world.exchange(
        "frontend", root, world.sign("agent", to="frontend", token=root, token_jti=value)
    )

    assert refused.status_code == 400


def test_a_deployment_can_require_every_assertion_to_name_its_token() -> None:
    world = World({"require_token_bound_delegation": True})
    root = world.token("agent")

    unbound = world.exchange("frontend", root, world.sign("agent", to="frontend", token=root))
    assert unbound.status_code == 400

    bound = world.exchange(
        "frontend",
        root,
        world.sign("agent", to="frontend", token=root, token_jti=claims_of(root)["jti"]),
    )
    assert bound.status_code == 200, bound.text

    metadata = world.http.get("/.well-known/oauth-authorization-server").json()
    assert metadata["delegation_assertion_token_binding_required"] is True


def test_the_requirement_is_off_unless_asked_for_and_the_metadata_says_so() -> None:
    world = World()

    metadata = world.http.get("/.well-known/oauth-authorization-server").json()

    assert metadata["delegation_assertion_token_binding_required"] is False


# --- an assertion for one destination ---------------------------------------------------


def test_a_delegator_can_say_where_its_authority_may_be_taken() -> None:
    world = World()
    root = world.token("agent")
    proof = world.sign("agent", to="frontend", token=root, resource=R2)

    elsewhere = world.exchange("frontend", root, proof, R3)
    assert elsewhere.status_code == 400
    assert elsewhere.json()["error"] == "invalid_request"

    # Not spent by the refusal; and it works for the destination it names.
    there = world.exchange("frontend", root, proof, R2)
    assert there.status_code == 200, there.text
    assert claims_of(there.json()["access_token"])["aud"] == R2


def test_a_delegator_can_allow_several_destinations() -> None:
    world = World()
    root = world.token("agent")

    for resource in (R2, R3):
        proof = world.sign("agent", to="frontend", token=root, resource=[R2, R3])
        assert world.exchange("frontend", root, proof, resource).status_code == 200


def test_without_a_destination_the_delegatee_is_limited_only_by_the_registry() -> None:
    """The gap as it was, for a delegator that says nothing."""
    world = World()
    root = world.token("agent")

    assert (
        world.exchange("frontend", root, world.sign("agent", to="frontend", token=root), R3)
    ).status_code == 200


@pytest.mark.parametrize("value", ["", [], [""], [R2, 7], 7, {"aud": R2}, True])
def test_a_destination_that_is_not_a_resource_or_a_list_of_them_is_refused(value) -> None:
    world = World()
    root = world.token("agent")

    refused = world.exchange(
        "frontend", root, world.sign("agent", to="frontend", token=root, resource=value)
    )

    assert refused.status_code == 400


# --- and the verifier holds a bundle to both ----------------------------------------------


def _bound_chain() -> tuple[World, dict[str, Any], dict[str, Any], tuple[str, str, str]]:
    world = World()
    t1 = world.token("agent")
    # The agent names everywhere its authority may ever go; the frontend then
    # narrows that to the one place it is sending it.
    hop1 = world.sign(
        "agent", to="frontend", token=t1, token_jti=claims_of(t1)["jti"], resource=[R2, R3]
    )
    t2 = world.exchange("frontend", t1, hop1, R2).json()["access_token"]
    hop2 = world.sign(
        "frontend", to="backend", token=t2, token_jti=claims_of(t2)["jti"], resource=[R3]
    )
    t3 = world.exchange("backend", t2, hop2, R3).json()["access_token"]
    bundle = build_bundle(
        claims_of(t3)["jti"],
        store=world.tokens,
        assertion_store=world.assertions,
        registry=world.registry,
        settings=world.settings,
    )
    return world, bundle, trusted_keys_from_registry(world.registry), (t1, t2, t3)


def _verify(world: World, bundle: dict[str, Any], keys: dict[str, Any]):
    return verify_bundle(bundle, trusted_keys=keys, expected_issuer=world.settings.issuer)


def test_a_chain_whose_assertions_name_their_tokens_and_destinations_verifies() -> None:
    world, bundle, keys, _ = _bound_chain()

    result = _verify(world, bundle, keys)

    assert result.ok, result.failures


def test_the_verifier_refuses_a_record_addressed_outside_what_was_delegated() -> None:
    """Without the member this edit passes: no delegator signed an audience.
    With it, one did."""
    import copy

    world, bundle, keys, _ = _bound_chain()
    rewritten = copy.deepcopy(bundle)
    rewritten["hops"][0]["audience"] = "https://api.example.com/payments"

    result = _verify(world, rewritten, keys)

    assert result.ok is False
    assert "outside the" in result.failures[0]
    assert result.hops[-1]["error"] == "audience outside delegation"


def test_the_verifier_refuses_a_hop_made_from_a_token_the_assertion_did_not_name() -> None:
    """The record a hop hangs from is renamed, consistently, so that nothing
    else notices: the parent link still agrees with itself."""
    import copy

    world, bundle, keys, _ = _bound_chain()
    rewritten = copy.deepcopy(bundle)
    root, first_hop = rewritten["hops"][-1], rewritten["hops"][-2]
    root["jti"] = first_hop["parent_jti"] = "some-other-token-of-the-agent"

    result = _verify(world, rewritten, keys)

    assert result.ok is False
    assert "this hop was made from 'some-other-token-of-the-agent'" in result.failures[0]
    assert result.hops[-1]["error"] == "token mismatch"


# --- what the adversarial review of all of the above found --------------------------------


def _reasons(caplog) -> list[str]:
    return [
        part.split("=", 1)[1]
        for record in caplog.records
        if record.name == "sts.audit"
        for part in record.getMessage().split()
        if part.startswith("reason=")
    ]


def test_a_client_cannot_reach_by_exchanging_its_own_token_what_it_may_not_ask_for() -> None:
    """Held to one resource on request, it asked for that one, delegated to
    itself, and exchanged its own token for any other. Two requests."""
    world = World(agent={"may_request_audiences": [R1], "max_delegation_depth": 1})
    assert world.request("agent", R2).status_code == 400
    own = world.token("agent", R1)

    refused = world.exchange("agent", own, world.sign("agent", to="agent", token=own), R2)

    assert refused.status_code == 400
    assert refused.json()["error"] == "invalid_target"
    # Narrowing its own token for the resource it *may* have still works.
    assert (
        world.exchange("agent", own, world.sign("agent", to="agent", token=own), R1)
    ).status_code == 200


def test_where_a_delegator_allowed_its_authority_to_go_holds_to_the_end_of_the_chain() -> None:
    """Scope and depth narrow down a chain. The destination did not: the next
    delegator said nothing about it, and the authority went on to a resource
    the first one had never named."""
    world = World()
    root = world.token("agent")
    first = world.exchange(
        "frontend", root, world.sign("agent", to="frontend", token=root, resource=R2), R2
    )
    assert first.status_code == 200, first.text
    onward = first.json()["access_token"]

    silent = world.sign("frontend", to="backend", token=onward)
    assert world.exchange("backend", onward, silent, R3).status_code == 400

    # Naming it does not help either: a later delegator can narrow, not add.
    louder = world.sign("frontend", to="backend", token=onward, resource=[R2, R3])
    assert world.exchange("backend", onward, louder, R3).status_code == 400


def test_a_later_delegator_can_narrow_where_the_authority_may_go() -> None:
    world = World()
    root = world.token("agent")
    first = world.exchange(
        "frontend", root, world.sign("agent", to="frontend", token=root, resource=[R2, R3]), R2
    )
    onward = first.json()["access_token"]

    narrowed = world.sign("frontend", to="backend", token=onward, resource=R3)
    assert world.exchange("backend", onward, narrowed, R3).status_code == 200


def test_a_chain_stops_when_the_identity_it_acts_for_has_ended() -> None:
    """Only the delegator used to be looked at. So after the agent's
    registration ran out, the two services went on extending the chain that
    acted in its name."""
    world = World()
    root = world.token("agent")
    first = world.exchange("frontend", root, world.sign("agent", to="frontend", token=root), R2)
    onward = first.json()["access_token"]
    proof = world.sign("frontend", to="backend", token=onward)

    for ended in ({"valid_until": _ends(timedelta(seconds=-1))}, {"active": False}):
        later = world.restarted_with(agent=ended)
        refused = later.exchange("backend", onward, proof, R3)
        assert refused.status_code == 400
        assert refused.json()["error"] == "invalid_request"

    # The control: nothing changed, and the same request goes through.
    assert world.exchange("backend", onward, proof, R3).status_code == 200


def test_a_token_whose_holder_has_ended_cannot_be_exchanged_even_without_assertions() -> None:
    """With hop proofs switched off no delegator is consulted at all."""
    world = World({"require_delegation_assertions": False})
    root = world.token("agent")

    later = world.restarted_with(
        {"require_delegation_assertions": False},
        agent={"valid_until": _ends(timedelta(seconds=-1))},
    )
    body = later.parties["frontend"].form(later.settings, grant_type=TOKEN_EXCHANGE_GRANT)
    body.update({"subject_token": root, "subject_token_type": ACCESS_TOKEN_TYPE, "resource": R2})

    assert later.http.post("/token", data=body).status_code == 400
    assert (
        world.http.post(
            "/token",
            data=world.parties["frontend"].form(world.settings, grant_type=TOKEN_EXCHANGE_GRANT)
            | {"subject_token": root, "subject_token_type": ACCESS_TOKEN_TYPE, "resource": R2},
        ).status_code
        == 200
    )


def test_the_audit_log_says_which_refusal_it_was_though_the_wire_does_not(caplog) -> None:
    """One answer for a caller; four different lines for an operator, who
    otherwise cannot tell a typing mistake in the registry from an attempt."""
    world = World(agent={"may_request_audiences": [R1]})
    root = world.token("agent")
    another = world.token("agent")
    named = world.sign(
        "agent", to="frontend", token=root, token_jti=claims_of(root)["jti"], resource=R2
    )

    with caplog.at_level(logging.INFO, logger="sts.audit"):
        not_entitled = world.request("agent", R2)
        unknown = world.request("agent", "https://api.example.com/nothing")
        wrong_token = world.exchange("frontend", another, named, R2)
        wrong_place = world.exchange("frontend", root, named, R3)

    assert not_entitled.json() == unknown.json()
    assert wrong_token.json() == wrong_place.json()
    assert _reasons(caplog) == [
        "target_not_entitled",
        "target_unknown",
        "delegation_token_mismatch",
        "delegation_resource_not_granted",
    ]


def test_a_list_that_names_a_resource_the_server_does_not_serve_is_reported_at_start_up(
    caplog,
) -> None:
    """A trailing slash in one entry refuses everything for that client, and on
    the wire that is indistinguishable from any other refusal."""
    with caplog.at_level(logging.WARNING, logger="sts"):
        World(agent={"may_request_audiences": [R1 + "/"]})

    warnings = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
    assert len(warnings) == 1
    assert "client agent lists" in warnings[0]
    assert "may_request_audiences" in warnings[0]

    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="sts"):
        World(agent={"may_request_audiences": [R1]})
    assert not [r for r in caplog.records if r.levelno == logging.WARNING]


def test_requiring_a_token_binding_on_assertions_that_are_not_required_is_refused() -> None:
    """The metadata said the binding was required while an exchange with no
    assertion at all went through."""
    with pytest.raises(ValueError, match="require_token_bound_delegation needs"):
        World({"require_token_bound_delegation": True, "require_delegation_assertions": False})


def test_the_server_refuses_to_start_from_an_unowned_registry_when_told_to(tmp_path) -> None:
    """The setting has to reach the loader, not only exist."""
    import json

    from sts.clients import ClientRegistryError

    path = tmp_path / "clients.json"
    path.write_text(
        json.dumps({"clients": {"svc": RegisteredClient(client_id="svc").registry_entry()}}),
        encoding="utf-8",
    )
    common = {"issuer": "http://localhost:8000", "client_registry_path": str(path)}

    create_app(settings=Settings(**common))  # loads
    with pytest.raises(ClientRegistryError, match="owner, purpose, approved_by missing"):
        create_app(settings=Settings(**common, require_client_governance=True))


def test_exporting_evidence_shows_a_reader_the_whole_chain_behind_a_token_it_may_read() -> None:
    """Not a defect, and not obvious: a client entitled to the *last* token's
    audience sees the records of the earlier ones, which it could not have
    introspected. A chain is its history. Pinned so the documents say so."""
    world = World(other={"may_introspect_audiences": [R3]})
    world_chain_root = world.token("agent")
    middle = world.exchange(
        "frontend", world_chain_root, world.sign("agent", to="frontend", token=world_chain_root), R2
    ).json()["access_token"]
    newest = world.exchange(
        "backend", middle, world.sign("frontend", to="backend", token=middle), R3
    ).json()["access_token"]

    assert world.introspect("other", middle) == {"active": False}
    exported = world.evidence("other", newest)

    assert exported.status_code == 200
    assert [hop["audience"] for hop in exported.json()["hops"]] == [R3, R2, R1]


# --- and the verifier, on the same points ---------------------------------------------------


def test_the_verifier_holds_every_later_record_to_what_an_earlier_delegator_allowed() -> None:
    import copy

    world, bundle, keys, _ = _bound_chain()
    # The agent allowed R2 and R3; the newest record is at R3. Move the *middle*
    # record somewhere the agent never named: its own assertion is the agent's.
    rewritten = copy.deepcopy(bundle)
    rewritten["hops"][1]["audience"] = R1

    result = _verify(world, rewritten, keys)

    assert result.ok is False
    assert "outside the" in result.failures[0]


def _typed_by_hand(world: World, hops: list[tuple[str, str, str, Any]]) -> dict[str, Any]:
    """A bundle for a chain the server would not issue, with every signature
    genuine: ``hops`` is (delegator, delegatee, audience, dlg.resource)."""
    from verifier.verify_chain import _link_hash

    issued = datetime.now(UTC)
    times = {
        "issued_at": issued.isoformat(),
        "expires_at": (issued + timedelta(seconds=300)).isoformat(),
        "revoked_at": None,
    }
    base = {"subject": "agent", "scope": ["read"]}
    records = [
        base
        | times
        | {
            "jti": "t0",
            "parent_jti": None,
            "client_id": "agent",
            "audience": R1,
            "act": None,
            "chain_hash": None,
        }
    ]
    previous_hash: str | None = None
    act: dict[str, Any] | None = None
    for depth, (delegator, delegatee, audience, resource) in enumerate(hops, start=1):
        proof = world.parties[delegator].delegation_assertion(
            world.settings,
            to=delegatee,
            subject="agent",
            scope="read",
            parent_hash=previous_hash,
            resource=resource,
        )
        previous_hash = _link_hash(previous_hash, proof)
        act = {"sub": delegatee} | ({"act": act} if act else {})
        records.append(
            base
            | times
            | {
                "jti": f"t{depth}",
                "parent_jti": f"t{depth - 1}",
                "client_id": delegatee,
                "audience": audience,
                "act": act,
                "chain_hash": previous_hash,
                "assertion": proof,
            }
        )
    return {
        "version": 1,
        "issuer": world.settings.issuer,
        "subject_jti": records[-1]["jti"],
        "hops": list(reversed(records)),
        "client_keys": {},
    }


@pytest.mark.parametrize(
    "resource",
    [{R2: 1}, [R2, 7], [R2, ""], []],
    ids=["an object", "a list with a number in it", "a list with an empty name", "an empty list"],
)
def test_the_verifier_refuses_a_destination_that_is_not_a_list_of_resources(resource) -> None:
    """A JSON object has members, and `in` on one tests its keys; a list with
    one good entry in it and one that is not a resource is not a list of
    resources."""
    world = World()
    bundle = _typed_by_hand(world, [("agent", "frontend", R2, resource)])

    result = _verify(world, bundle, trusted_keys_from_registry(world.registry))

    assert result.ok is False
    assert "resource is not a list of strings" in result.failures[0]


def test_the_verifier_does_not_let_a_later_delegator_widen_where_authority_may_go() -> None:
    """The server refuses this exchange, so it is typed by hand: the agent
    allowed R2, and the frontend, delegating onward, names R2 *and* R3."""
    world = World()
    keys = trusted_keys_from_registry(world.registry)

    widened = _typed_by_hand(
        world, [("agent", "frontend", R2, R2), ("frontend", "backend", R3, [R2, R3])]
    )
    result = _verify(world, widened, keys)
    assert result.ok is False
    assert "outside the" in result.failures[0]

    # The control: the same chain, staying where the agent allowed.
    stayed = _typed_by_hand(
        world, [("agent", "frontend", R2, R2), ("frontend", "backend", R2, [R2, R3])]
    )
    assert _verify(world, stayed, keys).ok is True


def test_an_assertion_is_refused_for_a_destination_it_does_not_name_on_its_own() -> None:
    """The exchange checks the chain's limit. The assertion is also checked by
    itself, so that verifying one does not depend on who called."""
    from sts.delegation import InvalidDelegation, verify_delegation_assertion

    world = World()
    now = datetime.now(UTC)

    def check(target: str):
        proof = world.parties["agent"].delegation_assertion(
            world.settings, to="frontend", subject="agent", scope="read", resource=R2
        )
        return verify_delegation_assertion(
            assertion=proof,
            expected_delegator="agent",
            expected_delegatee="frontend",
            expected_subject="agent",
            expected_parent_hash=None,
            target=target,
            registry=world.registry,
            settings=world.settings,
            now=now,
        )

    assert check(R2).resources == frozenset({R2})
    with pytest.raises(InvalidDelegation) as refused:
        check(R3)
    assert refused.value.reason_code == "delegation_resource_not_granted"


@pytest.mark.parametrize("who", ["agent", "frontend", "backend"])
def test_the_verifier_refuses_a_hop_that_involves_a_client_after_its_registration_ended(
    who,
) -> None:
    """With the registry as trust anchor a disabled client's key was dropped
    and an *expired* client's was not: a registration years over still signed
    hops that verified."""
    from verifier.verify_chain import client_ends_from_registry

    world, bundle, keys, _ = _bound_chain()
    hop_time = datetime.fromisoformat(bundle["hops"][0]["issued_at"])

    def verify(ends: dict[str, str]):
        document = {"clients": {name: {"valid_until": end} for name, end in ends.items()}}
        return verify_bundle(
            bundle,
            trusted_keys=keys,
            expected_issuer=world.settings.issuer,
            client_ends=client_ends_from_registry(document),
        )

    assert verify({who: (hop_time + timedelta(days=1)).isoformat()}).ok is True

    ended = verify({who: (hop_time - timedelta(days=1)).isoformat()})
    assert ended.ok is False
    assert "registration" in ended.failures[0]
    assert "ended" in ended.failures[0]


def test_the_verifier_reads_an_end_date_as_the_server_does() -> None:
    from sts.clients import registration_end as servers
    from verifier.verify_chain import client_ends_from_registry
    from verifier.verify_chain import registration_end as verifiers

    for written in (
        "2027-06-30",
        "2027-06-30T12:00:00",
        "2027-06-30T12:00:00+02:00",
        "2027-06-30T12:00:00Z",
    ):
        assert verifiers(written) == servers(written), written
    assert verifiers("2027-06-30") == datetime(2027, 7, 1, tzinfo=UTC)

    with pytest.raises(ValueError, match="valid_until cannot be read"):
        client_ends_from_registry({"clients": {"svc": {"valid_until": "soon"}}})
    assert client_ends_from_registry({"clients": {"svc": {}}}) == {}


def test_the_verifiers_command_line_applies_an_end_date_from_the_registry(tmp_path, capsys) -> None:
    import json

    from verifier.verify_chain import main as verify_main

    world, bundle, keys, _ = _bound_chain()
    (tmp_path / "bundle.json").write_text(json.dumps(bundle), encoding="utf-8")

    def registry(**agent: str) -> str:
        document = {
            "clients": {
                name: {
                    "jwks": entry["keys"],
                    "allowed_scopes": ["read", "write"],
                    "max_delegation_depth": 0 if name == "agent" else 4,
                }
                | (agent if name == "agent" else {})
                for name, entry in keys.items()
            }
        }
        path = tmp_path / "clients.json"
        path.write_text(json.dumps(document), encoding="utf-8")
        return str(path)

    base = [str(tmp_path / "bundle.json"), "--issuer", world.settings.issuer, "--registry"]

    assert verify_main([*base, registry()]) == 0
    assert verify_main([*base, registry(valid_until="2099-01-01")]) == 0
    capsys.readouterr()
    assert verify_main([*base, registry(valid_until="2020-01-01")]) == 1
    assert "registration that ended" in capsys.readouterr().out
    assert verify_main([*base, registry(valid_until="soon")]) == 2
