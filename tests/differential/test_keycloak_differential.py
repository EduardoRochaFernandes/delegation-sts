"""This STS and Keycloak, given the same RFC 8693 requests.

Two servers that implement one RFC should agree on what the RFC fixes, and any
place they differ should be a decision somebody can point at. These tests send
the same requests to both, assert the agreements, and pin every divergence with
its reason. ``docs/keycloak-comparison.md`` is the prose version.

They are observations of a real server, so they need one. Without the three
``STS_KEYCLOAK_*`` variables the module is skipped; CI starts Keycloak in a
container and runs it. The expected Keycloak answers were recorded against
26.8.4 with the ``token-exchange-delegation`` preview feature enabled, and a
different version may legitimately answer differently.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from sts.app import create_app
from sts.clients import ClientRegistry
from sts.config import TOKEN_EXCHANGE_GRANT, Settings

from ..conftest import RESOURCE, SECOND_RESOURCE, THIRD_RESOURCE, RegisteredClient  # noqa: TID252
from . import keycloak_lab as kc

pytestmark = [
    pytest.mark.differential,
    pytest.mark.skipif(
        not kc.configured(),
        reason="needs a running Keycloak: set STS_KEYCLOAK_URL, STS_KEYCLOAK_ADMIN and "
        "STS_KEYCLOAK_ADMIN_PASSWORD (docs/keycloak-comparison.md)",
    ),
]


# --- the two servers, set up to mean the same thing -----------------------------
#
#   initial     obtains a token meant for a first service
#   requester   is that first service; it may exchange the token onwards
#   stranger    is a registered client the token was never meant for


@pytest.fixture(scope="module")
def keycloak():
    lab = kc.KeycloakLab()
    try:
        lab.add_client("target-a", token_exchange=False)
        lab.add_client("target-b", token_exchange=False)
        lab.add_client("initial", audiences=("requester", "target-a"))
        lab.add_client("requester", audiences=("target-a", "target-b"))
        lab.add_client("stranger", audiences=("target-a",))
        # For delegation: a user, the application they sign in to, two agents.
        lab.add_user("alice")
        lab.add_client(
            "web-app",
            standardFlowEnabled=True,
            consentRequired=True,
            serviceAccountsEnabled=False,
            redirectUris=[kc.REDIRECT_URI],
        )
        lab.add_client("agent")
        lab.add_client("second-agent")
        lab.allow_delegation_to("agent", "second-agent")
        yield lab
    finally:
        lab.close()


class Ours:
    """This project's server, in-process, with the equivalent three clients."""

    def __init__(self, *, proofs: bool) -> None:
        self.settings = Settings(
            issuer="http://localhost:8000",
            resource_audiences=(RESOURCE, SECOND_RESOURCE, THIRD_RESOURCE),
            require_delegation_assertions=proofs,
        )
        self.clients = {
            name: RegisteredClient(client_id=name)
            for name in ("initial", "requester", "stranger", "second-agent")
        }
        registry = ClientRegistry.from_mapping(
            {
                "clients": {
                    "initial": self.clients["initial"].registry_entry(
                        allowed_scopes=["read", "write"], max_delegation_depth=0
                    ),
                    "requester": self.clients["requester"].registry_entry(
                        allowed_scopes=["read", "write"],
                        max_delegation_depth=4,
                        serves_audiences=[RESOURCE],
                    ),
                    "second-agent": self.clients["second-agent"].registry_entry(
                        allowed_scopes=["read", "write"],
                        max_delegation_depth=4,
                        serves_audiences=[SECOND_RESOURCE],
                    ),
                    "stranger": self.clients["stranger"].registry_entry(
                        allowed_scopes=["read", "write"], max_delegation_depth=4
                    ),
                }
            }
        )
        self.http = TestClient(create_app(settings=self.settings, registry=registry))

    def subject_token(self) -> str:
        body = self.clients["initial"].form(self.settings, grant_type="client_credentials")
        body["resource"] = RESOURCE
        return self.http.post("/token", data=body).json()["access_token"]

    def exchange(self, client_id: str, **parameters: str | None):
        body: dict[str, str | None] = dict(
            self.clients[client_id].form(self.settings, grant_type=TOKEN_EXCHANGE_GRANT)
        )
        body["subject_token_type"] = kc.ACCESS_TOKEN
        body["resource"] = SECOND_RESOURCE
        body.update(parameters)
        return self.http.post("/token", data={k: v for k, v in body.items() if v is not None})


@pytest.fixture
def ours() -> Ours:
    return Ours(proofs=False)


# --- where the RFC decides, the two agree ---------------------------------------


def test_both_answer_a_successful_exchange_in_the_rfc_8693_shape(keycloak, ours) -> None:
    """RFC 8693 s2.2.1: access_token, issued_token_type, token_type, expires_in."""
    theirs = keycloak.exchange("requester", subject_token=keycloak.client_credentials("initial"))
    mine = ours.exchange("requester", subject_token=ours.subject_token())

    for response in (theirs, mine):
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["issued_token_type"] == kc.ACCESS_TOKEN
        assert body["token_type"].lower() == "bearer"
        assert isinstance(body["expires_in"], int) and body["expires_in"] > 0
        assert body["access_token"].count(".") == 2
        assert "no-store" in response.headers["cache-control"]


def test_neither_lets_an_exchanged_token_outlive_its_subject(keycloak, ours) -> None:
    their_subject = keycloak.client_credentials("initial")
    theirs = keycloak.exchange("requester", subject_token=their_subject).json()["access_token"]
    my_subject = ours.subject_token()
    mine = ours.exchange("requester", subject_token=my_subject).json()["access_token"]

    assert kc.claims_of(theirs)["exp"] <= kc.claims_of(their_subject)["exp"]
    assert kc.claims_of(mine)["exp"] <= kc.claims_of(my_subject)["exp"]


def test_neither_changes_whose_token_it_is(keycloak, ours) -> None:
    """Delegation, not impersonation: `sub` survives the exchange on both."""
    their_subject = keycloak.client_credentials("initial")
    theirs = keycloak.exchange("requester", subject_token=their_subject).json()["access_token"]
    my_subject = ours.subject_token()
    mine = ours.exchange("requester", subject_token=my_subject).json()["access_token"]

    assert kc.claims_of(theirs)["sub"] == kc.claims_of(their_subject)["sub"]
    assert kc.claims_of(mine)["sub"] == kc.claims_of(my_subject)["sub"]


@pytest.mark.parametrize(
    "broken",
    [
        {"subject_token": None},
        {"subject_token_type": None},
        {"subject_token": "not.a.token"},
        {"subject_token_type": kc.SAML2},
        {"requested_token_type": kc.SAML2},
    ],
    ids=[
        "no subject_token",
        "no subject_token_type",
        "unverifiable subject_token",
        "unsupported subject_token_type",
        "unsupported requested_token_type",
    ],
)
def test_both_refuse_a_malformed_request_as_invalid_request(keycloak, ours, broken) -> None:
    """RFC 8693 s2.2.2 names `invalid_request` for these, and both use it."""
    theirs = keycloak.exchange(
        "requester", **{"subject_token": keycloak.client_credentials("initial"), **broken}
    )
    mine = ours.exchange("requester", **{"subject_token": ours.subject_token(), **broken})

    for response in (theirs, mine):
        assert response.status_code == 400, response.text
        assert response.json()["error"] == "invalid_request"
        assert "access_token" not in response.json()


def test_both_refuse_a_scope_nobody_granted_as_invalid_scope(keycloak, ours) -> None:
    theirs = keycloak.exchange(
        "requester", subject_token=keycloak.client_credentials("initial"), scope="does-not-exist"
    )
    mine = ours.exchange("requester", subject_token=ours.subject_token(), scope="does-not-exist")

    for response in (theirs, mine):
        assert response.status_code == 400
        assert response.json()["error"] == "invalid_scope"


def test_both_narrow_the_audience_to_the_one_requested(keycloak, ours) -> None:
    theirs = keycloak.exchange(
        "requester", subject_token=keycloak.client_credentials("initial"), audience="target-b"
    )
    mine = ours.exchange(
        "requester", subject_token=ours.subject_token(), resource=None, audience=SECOND_RESOURCE
    )

    assert kc.claims_of(theirs.json()["access_token"])["aud"] == "target-b"
    assert kc.claims_of(mine.json()["access_token"])["aud"] == SECOND_RESOURCE


# --- both refuse, but answer differently ----------------------------------------
#
# The refusal is what matters for security and it is the same. The status and
# error code differ, and each difference is pinned here so a change is noticed.


def test_both_refuse_a_client_the_subject_token_was_not_meant_for(keycloak, ours) -> None:
    """Keycloak says why (403 access_denied). This server deliberately does not:
    it answers exactly as it does for a token that does not exist, so a client
    cannot use the exchange endpoint to learn which tokens are real."""
    theirs = keycloak.exchange("stranger", subject_token=keycloak.client_credentials("initial"))
    mine = ours.exchange("stranger", subject_token=ours.subject_token())
    unknown = ours.exchange("stranger", subject_token="not.a.token")

    assert (theirs.status_code, theirs.json()["error"]) == (403, "access_denied")
    assert (mine.status_code, mine.json()["error"]) == (400, "invalid_request")
    assert mine.json() == unknown.json()


def test_both_refuse_an_unknown_target(keycloak, ours) -> None:
    """RFC 8693 s2.2.2 defines `invalid_target` for this. Keycloak 26.8.4 answers
    `invalid_client`, because its targets are clients."""
    theirs = keycloak.exchange(
        "requester", subject_token=keycloak.client_credentials("initial"), audience="no-such"
    )
    mine = ours.exchange(
        "requester", subject_token=ours.subject_token(), resource="https://api.example.com/none"
    )

    assert (theirs.status_code, theirs.json()["error"]) == (400, "invalid_client")
    assert (mine.status_code, mine.json()["error"]) == (400, "invalid_target")


def test_both_refuse_a_client_that_fails_authentication(keycloak, ours) -> None:
    """Different methods (shared secret there, private_key_jwt here, ADR 0002) and
    different codes: Keycloak 401 unauthorized_client, this server 400
    invalid_client (ADR 0003)."""
    theirs = keycloak.exchange(
        "requester", subject_token=keycloak.client_credentials("initial"), client_secret="wrong"
    )
    assertion = ours.clients["requester"].form(ours.settings)["client_assertion"]
    mine = ours.exchange(
        "requester",
        subject_token=ours.subject_token(),
        client_assertion=assertion[:-8] + "AAAAAAAA",
    )

    assert (theirs.status_code, theirs.json()["error"]) == (401, "unauthorized_client")
    assert (mine.status_code, mine.json()["error"]) == (400, "invalid_client")


# --- the divergences that are the point -----------------------------------------


def test_a_standard_keycloak_exchange_leaves_no_actor_and_this_server_always_does(
    keycloak, ours
) -> None:
    """After Keycloak's standard exchange the token names its current holder in
    `azp` and nothing else: there is no `act`. Here every exchange records one."""
    theirs = keycloak.exchange("requester", subject_token=keycloak.client_credentials("initial"))
    mine = ours.exchange("requester", subject_token=ours.subject_token())

    their_claims = kc.claims_of(theirs.json()["access_token"])
    assert "act" not in their_claims
    assert their_claims["azp"] == "requester"
    assert kc.claims_of(mine.json()["access_token"])["act"] == {"sub": "requester"}


def test_keycloak_ignores_the_resource_parameter_and_this_server_honours_it(keycloak, ours) -> None:
    """RFC 8707. Keycloak's documentation says `resource` is not supported yet;
    in practice the request succeeds and the parameter changes nothing."""
    subject = keycloak.client_credentials("initial")
    plain = keycloak.exchange("requester", subject_token=subject)
    with_resource = keycloak.exchange(
        "requester", subject_token=subject, resource="https://api.example.com/anything"
    )
    mine = ours.exchange("requester", subject_token=ours.subject_token(), resource=THIRD_RESOURCE)

    assert with_resource.status_code == 200
    assert (
        kc.claims_of(with_resource.json()["access_token"])["aud"]
        == kc.claims_of(plain.json()["access_token"])["aud"]
    )
    assert kc.claims_of(mine.json()["access_token"])["aud"] == THIRD_RESOURCE


def test_keycloak_will_issue_an_id_token_and_this_server_will_not(keycloak, ours) -> None:
    """ADR 0005: this server issues delegated access tokens and nothing else."""
    theirs = keycloak.exchange(
        "requester",
        subject_token=keycloak.client_credentials("initial"),
        requested_token_type=kc.ID_TOKEN,
    )
    mine = ours.exchange(
        "requester", subject_token=ours.subject_token(), requested_token_type=kc.ID_TOKEN
    )

    assert theirs.status_code == 200
    assert theirs.json()["issued_token_type"] == kc.ID_TOKEN
    assert (mine.status_code, mine.json()["error"]) == (400, "invalid_request")


# --- delegation ---------------------------------------------------------------


@pytest.fixture(scope="module")
def keycloak_delegated(keycloak):
    """Alice signs in to web-app and consents to `agent` acting for her."""
    subject = keycloak.login_with_consent("web-app", "alice", "openid delegation:client:agent")
    response = keycloak.exchange(
        "agent",
        subject_token=subject,
        actor_token=keycloak.client_credentials("agent"),
        actor_token_type=kc.ACCESS_TOKEN,
    )
    assert response.status_code == 200, response.text
    return {"subject": subject, "delegated": response.json()["access_token"]}


def test_keycloak_authorises_delegation_with_a_claim_it_writes_itself(
    keycloak, keycloak_delegated
) -> None:
    """The record that Alice agreed is `may_act`, inside a token Keycloak signed.
    Nothing signed by Alice, or by anything other than the issuer, exists."""
    subject = kc.claims_of(keycloak_delegated["subject"])

    assert subject["may_act"]["client_id"] == "agent"
    assert set(subject["may_act"]) == {"sub", "client_id"}
    assert subject["iss"] == f"{keycloak.base}/realms/{keycloak.realm}"


def test_the_two_act_claims_have_the_rfc_shape_but_different_members(
    keycloak_delegated,
) -> None:
    """RFC 8693 s4.1 requires `sub` inside `act` and allows more. Keycloak adds
    `client_id` and uses the service account's id as `sub`; here `sub` is the
    client id and there is nothing else."""
    their_act = kc.claims_of(keycloak_delegated["delegated"])["act"]

    proving = Ours(proofs=True)
    subject = proving.subject_token()
    hop = proving.clients["initial"].delegation_assertion(
        proving.settings, to="requester", subject="initial", scope="read"
    )
    mine = proving.exchange("requester", subject_token=subject, delegation_assertion=hop)
    my_act = kc.claims_of(mine.json()["access_token"])["act"]

    assert set(their_act) == {"sub", "client_id"}
    assert their_act["client_id"] == "agent"
    assert my_act == {"sub": "requester"}


def test_keycloak_refuses_an_actor_the_user_did_not_name(keycloak, keycloak_delegated) -> None:
    """The same guarantee this server gets from the delegator's signature."""
    theirs = keycloak.exchange(
        "second-agent",
        subject_token=keycloak_delegated["subject"],
        actor_token=keycloak.client_credentials("second-agent"),
        actor_token_type=kc.ACCESS_TOKEN,
    )

    proving = Ours(proofs=True)
    hop_for_someone_else = proving.clients["initial"].delegation_assertion(
        proving.settings, to="second-agent", subject="initial", scope="read"
    )
    mine = proving.exchange(
        "requester",
        subject_token=proving.subject_token(),
        delegation_assertion=hop_for_someone_else,
    )

    assert (theirs.status_code, theirs.json()["error"]) == (400, "invalid_request")
    assert (mine.status_code, mine.json()["error"]) == (400, "invalid_request")


def test_keycloak_stops_at_one_hop_and_this_server_builds_a_chain(
    keycloak, keycloak_delegated
) -> None:
    """The difference this project exists for.

    A token Keycloak issued by delegation cannot be exchanged again: not as a
    standard exchange, and not as a second delegation. So there is one actor,
    and no chain to audit. Here a second hop is allowed when the first actor
    signs for it, and the token carries the nested `act` plus a hash that binds
    every signed hop behind it.
    """
    delegated = keycloak_delegated["delegated"]
    standard = keycloak.exchange("second-agent", subject_token=delegated)
    as_delegation = keycloak.exchange(
        "second-agent",
        subject_token=delegated,
        actor_token=keycloak.client_credentials("second-agent"),
        actor_token_type=kc.ACCESS_TOKEN,
    )
    assert (standard.status_code, standard.json()["error"]) == (400, "invalid_request")
    assert (as_delegation.status_code, as_delegation.json()["error"]) == (400, "invalid_request")

    proving = Ours(proofs=True)
    first = proving.exchange(
        "requester",
        subject_token=proving.subject_token(),
        delegation_assertion=proving.clients["initial"].delegation_assertion(
            proving.settings, to="requester", subject="initial", scope="read"
        ),
    ).json()["access_token"]
    second = proving.exchange(
        "second-agent",
        subject_token=first,
        resource=THIRD_RESOURCE,
        delegation_assertion=proving.clients["requester"].delegation_assertion(
            proving.settings,
            to="second-agent",
            subject="initial",
            scope="read",
            parent_hash=kc.claims_of(first)["chain_hash"],
        ),
    )

    assert second.status_code == 200, second.text
    claims = kc.claims_of(second.json()["access_token"])
    assert claims["act"] == {"sub": "second-agent", "act": {"sub": "requester"}}
    assert claims["chain_hash"] != kc.claims_of(first)["chain_hash"]


def test_keycloak_delegation_needs_a_consenting_user_and_this_server_needs_none(
    keycloak, ours
) -> None:
    """A workload's own token carries no `may_act`, so in Keycloak one service
    cannot delegate to another. That case is the one this server is built for."""
    theirs = keycloak.exchange(
        "requester",
        subject_token=keycloak.client_credentials("initial"),
        actor_token=keycloak.client_credentials("requester"),
        actor_token_type=kc.ACCESS_TOKEN,
    )
    mine = ours.exchange("requester", subject_token=ours.subject_token())

    assert (theirs.status_code, theirs.json()["error"]) == (400, "invalid_request")
    assert mine.status_code == 200
