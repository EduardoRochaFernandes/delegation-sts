"""Signed hop assertions: the mechanism this project exists for.

RFC 8693's `act` chain records who acted. These tests are about the part it
leaves out — proving that each hop was *authorised* by the one before it.

The delegator signs; the delegatee presents. A client therefore cannot invent
authority it was not given, because it cannot produce the delegator's signature.
"""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from joserfc.jwk import ECKey

from sts.app import create_app
from sts.clients import ClientRegistry
from sts.config import TOKEN_EXCHANGE_GRANT
from sts.delegation import AssertionStore, link_hash
from sts.keystore import KeyStore
from sts.metadata import ACCESS_TOKEN_TYPE
from sts.replay import JtiCache
from sts.tokens import TokenStore

from ..conftest import (  # noqa: TID252
    OMIT,
    RESOURCE,
    SECOND_RESOURCE,
    THIRD_RESOURCE,
    RegisteredClient,
)

pytestmark = pytest.mark.negative


def _claims(token: str) -> dict:
    payload = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


@pytest.fixture
def proving(proving_settings):
    """A server that requires hop proofs, plus three clients."""
    agent = RegisteredClient(client_id="agent")
    frontend = RegisteredClient(client_id="frontend")
    backend = RegisteredClient(client_id="backend")
    registry = ClientRegistry.from_mapping(
        {
            "clients": {
                "agent": agent.registry_entry(
                    allowed_scopes=["read", "write"], max_delegation_depth=0
                ),
                "frontend": frontend.registry_entry(
                    allowed_scopes=["read", "write"],
                    max_delegation_depth=4,
                    serves_audiences=[RESOURCE],
                ),
                "backend": backend.registry_entry(
                    allowed_scopes=["read", "write"],
                    max_delegation_depth=4,
                    serves_audiences=[SECOND_RESOURCE],
                ),
            }
        }
    )
    token_store, assertion_store = TokenStore(), AssertionStore()
    http = TestClient(
        create_app(
            settings=proving_settings,
            registry=registry,
            jti_cache=JtiCache(),
            token_store=token_store,
            assertion_store=assertion_store,
        )
    )
    return {
        "http": http,
        "settings": proving_settings,
        "agent": agent,
        "frontend": frontend,
        "backend": backend,
        "tokens": token_store,
        "assertions": assertion_store,
    }


def _obtain(p, rc, resource=RESOURCE) -> str:
    body = rc.form(p["settings"], grant_type="client_credentials")
    body["resource"] = resource
    response = p["http"].post("/token", data=body)
    assert response.status_code == 200, response.text
    return response.json()["access_token"]


def _exchange(p, actor, subject, assertion, *, resource=SECOND_RESOURCE, **extra):
    body = actor.form(p["settings"], grant_type=TOKEN_EXCHANGE_GRANT)
    body.update(
        {
            "subject_token": subject,
            "subject_token_type": ACCESS_TOKEN_TYPE,
            "resource": resource,
        }
    )
    if assertion is not None:
        body["delegation_assertion"] = assertion
    body.update(extra)
    return p["http"].post("/token", data=body)


# --- the proof is required and must come from the right party ------------------


def test_an_exchange_without_a_hop_proof_is_refused(proving) -> None:
    """The whole point: an unproven hop does not happen."""
    subject = _obtain(proving, proving["agent"])

    response = _exchange(proving, proving["frontend"], subject, None)

    assert response.status_code == 400
    assert response.json()["error"] == "invalid_request"


def test_a_hop_signed_by_the_delegator_is_accepted(proving) -> None:
    subject = _obtain(proving, proving["agent"])
    assertion = proving["agent"].delegation_assertion(
        proving["settings"], to="frontend", subject="agent", scope="read"
    )

    response = _exchange(proving, proving["frontend"], subject, assertion)

    assert response.status_code == 200, response.text
    claims = _claims(response.json()["access_token"])
    assert claims["act"] == {"sub": "frontend"}
    assert claims["chain_hash"]


def test_a_client_cannot_sign_its_own_authorisation(proving) -> None:
    """The delegatee signing for itself is the forgery the mechanism prevents."""
    subject = _obtain(proving, proving["agent"])
    self_signed = proving["frontend"].delegation_assertion(
        proving["settings"], to="frontend", subject="agent", scope="read"
    )

    response = _exchange(proving, proving["frontend"], subject, self_signed)

    assert response.status_code == 400
    assert response.json()["error"] == "invalid_request"


def test_a_third_partys_signature_does_not_authorise_a_hop(proving) -> None:
    """backend is a registered, active client — but not the delegator here."""
    subject = _obtain(proving, proving["agent"])
    wrong_signer = proving["backend"].delegation_assertion(
        proving["settings"], to="frontend", subject="agent", scope="read"
    )

    response = _exchange(proving, proving["frontend"], subject, wrong_signer)

    assert response.status_code == 400


def test_an_unregistered_key_cannot_authorise_a_hop(proving) -> None:
    subject = _obtain(proving, proving["agent"])
    attacker_key = ECKey.generate_key("P-256", auto_kid=True)
    forged = proving["agent"].delegation_assertion(
        proving["settings"],
        to="frontend",
        subject="agent",
        scope="read",
        key=attacker_key,
        header={"kid": attacker_key.thumbprint()},
    )

    response = _exchange(proving, proving["frontend"], subject, forged)

    assert response.status_code == 400


def test_the_assertion_must_name_the_presenting_client(proving) -> None:
    """An assertion delegating to someone else is not this client's authority."""
    subject = _obtain(proving, proving["agent"])
    for_backend = proving["agent"].delegation_assertion(
        proving["settings"], to="backend", subject="agent", scope="read"
    )

    response = _exchange(proving, proving["frontend"], subject, for_backend)

    assert response.status_code == 400


def test_the_assertion_must_concern_the_tokens_subject(proving) -> None:
    subject = _obtain(proving, proving["agent"])
    wrong_subject = proving["agent"].delegation_assertion(
        proving["settings"], to="frontend", subject="someone-else", scope="read"
    )

    response = _exchange(proving, proving["frontend"], subject, wrong_subject)

    assert response.status_code == 400


# --- binding to one chain ---------------------------------------------------------


def test_an_assertion_cannot_be_replayed_onto_another_chain(proving) -> None:
    """`parent_hash` ties the proof to one exact chain position."""
    first = _obtain(proving, proving["agent"])
    second = _obtain(proving, proving["agent"])
    assertion = proving["agent"].delegation_assertion(
        proving["settings"], to="frontend", subject="agent", scope="read"
    )

    assert _exchange(proving, proving["frontend"], first, assertion).status_code == 200
    # Same assertion, different subject token.
    replayed = _exchange(proving, proving["frontend"], second, assertion)

    assert replayed.status_code == 400


def test_an_assertion_is_single_use(proving) -> None:
    subject = _obtain(proving, proving["agent"])
    assertion = proving["agent"].delegation_assertion(
        proving["settings"], to="frontend", subject="agent", scope="read"
    )

    assert _exchange(proving, proving["frontend"], subject, assertion).status_code == 200
    assert _exchange(proving, proving["frontend"], subject, assertion).status_code == 400


def test_a_second_hop_must_carry_the_first_hops_chain_hash(proving) -> None:
    """The second delegator must bind to where the chain actually is."""
    subject = _obtain(proving, proving["agent"])
    hop1 = proving["agent"].delegation_assertion(
        proving["settings"], to="frontend", subject="agent", scope="read"
    )
    token2 = _exchange(proving, proving["frontend"], subject, hop1).json()["access_token"]
    chain_hash = _claims(token2)["chain_hash"]

    # Bound to a hash that is not this chain's: refused.
    wrong = proving["frontend"].delegation_assertion(
        proving["settings"],
        to="backend",
        subject="agent",
        scope="read",
        parent_hash="x" * 43,
    )
    assert (
        _exchange(proving, proving["backend"], token2, wrong, resource=THIRD_RESOURCE).status_code
        == 400
    )

    # Bound correctly: accepted.
    right = proving["frontend"].delegation_assertion(
        proving["settings"],
        to="backend",
        subject="agent",
        scope="read",
        parent_hash=chain_hash,
    )
    assert (
        _exchange(proving, proving["backend"], token2, right, resource=THIRD_RESOURCE).status_code
        == 200
    )


def test_a_hop_with_no_parent_hash_cannot_extend_a_chain(proving) -> None:
    subject = _obtain(proving, proving["agent"])
    hop1 = proving["agent"].delegation_assertion(
        proving["settings"], to="frontend", subject="agent", scope="read"
    )
    token2 = _exchange(proving, proving["frontend"], subject, hop1).json()["access_token"]

    unbound = proving["frontend"].delegation_assertion(
        proving["settings"], to="backend", subject="agent", scope="read", parent_hash=None
    )

    response = _exchange(proving, proving["backend"], token2, unbound, resource=THIRD_RESOURCE)

    assert response.status_code == 400


# --- what the assertion permits ----------------------------------------------------


def test_scope_is_bounded_by_what_was_actually_delegated(proving) -> None:
    """The actor is registered for `write`, and the subject token carries it —
    but the delegator only delegated `read`."""
    subject = _obtain(proving, proving["agent"])
    assertion = proving["agent"].delegation_assertion(
        proving["settings"], to="frontend", subject="agent", scope="read"
    )

    response = _exchange(proving, proving["frontend"], subject, assertion, scope="read write")

    assert response.status_code == 400
    assert response.json()["error"] == "invalid_scope"


def test_the_default_scope_is_what_was_delegated(proving) -> None:
    subject = _obtain(proving, proving["agent"])
    assertion = proving["agent"].delegation_assertion(
        proving["settings"], to="frontend", subject="agent", scope="read"
    )

    response = _exchange(proving, proving["frontend"], subject, assertion)

    assert response.json()["scope"] == "read"


def test_the_assertion_can_cap_the_chain_depth(proving) -> None:
    subject = _obtain(proving, proving["agent"])
    only_one_hop = proving["agent"].delegation_assertion(
        proving["settings"], to="frontend", subject="agent", scope="read", max_depth=1
    )
    token2 = _exchange(proving, proving["frontend"], subject, only_one_hop).json()["access_token"]

    # The next delegator permits more, but hop 2 exceeds what hop 1 allowed... so
    # the cap must come from the *new* assertion, which is what this checks.
    capped = proving["frontend"].delegation_assertion(
        proving["settings"],
        to="backend",
        subject="agent",
        scope="read",
        parent_hash=_claims(token2)["chain_hash"],
        max_depth=1,
    )

    response = _exchange(proving, proving["backend"], token2, capped, resource=THIRD_RESOURCE)

    assert response.status_code == 400
    assert response.json()["error"] == "invalid_request"


# --- shape of the assertion ----------------------------------------------------------


@pytest.mark.parametrize(
    ("header", "claims"),
    [
        ({"typ": "JWT"}, None),
        ({"typ": "at+jwt"}, None),
        ({"typ": OMIT}, None),
        (None, {"exp": OMIT}),
        (None, {"iat": OMIT}),
        (None, {"jti": OMIT}),
        (None, {"aud": "https://evil.example.com"}),
        # RFC 10070 s4: not the token endpoint, and not the issuer among others.
        (None, {"aud": "http://localhost:8000/token"}),
        (None, {"aud": ["http://localhost:8000", "https://evil.example.com"]}),
        (None, {"dlg": OMIT}),
        (None, {"dlg": {"to": "frontend", "scope": "read"}}),  # no max_depth
        (None, {"dlg": {"to": "frontend", "scope": "read", "max_depth": 0}}),
        (None, {"dlg": {"to": "frontend", "max_depth": 1}}),  # no scope
    ],
)
def test_malformed_assertions_are_refused(header, claims, proving) -> None:
    subject = _obtain(proving, proving["agent"])
    assertion = proving["agent"].delegation_assertion(
        proving["settings"],
        to="frontend",
        subject="agent",
        scope="read",
        header=header,
        claims=claims,
    )

    response = _exchange(proving, proving["frontend"], subject, assertion)

    assert response.status_code == 400, f"accepted header={header} claims={claims}"


def _with_header(assertion: str, **overrides) -> str:
    """Rewrite an assertion's header, leaving the signature stale.

    Needed because joserfc refuses to *produce* a token whose header lies about
    the key — correct of it, but it leaves the attack untestable otherwise. The
    server must reject on the header before reaching the signature.
    """
    header_b64, payload_b64, signature = assertion.split(".")
    header = json.loads(base64.urlsafe_b64decode(header_b64 + "=" * (-len(header_b64) % 4)))
    header.update(overrides)
    new_header = base64.urlsafe_b64encode(json.dumps(header).encode()).rstrip(b"=").decode()
    return f"{new_header}.{payload_b64}.{signature}"


@pytest.mark.parametrize("alg", ["HS256", "none", "ES512"])
def test_a_symmetric_or_unsupported_algorithm_is_refused(alg, proving) -> None:
    """HS256 would let the delegator's *public* key authorise its own hops."""
    subject = _obtain(proving, proving["agent"])
    valid = proving["agent"].delegation_assertion(
        proving["settings"], to="frontend", subject="agent", scope="read"
    )

    response = _exchange(proving, proving["frontend"], subject, _with_header(valid, alg=alg))

    assert response.status_code == 400


def test_an_expired_assertion_is_refused(proving) -> None:
    subject = _obtain(proving, proving["agent"])
    stale = proving["agent"].delegation_assertion(
        proving["settings"],
        to="frontend",
        subject="agent",
        scope="read",
        now=datetime.now(UTC) - timedelta(seconds=600),
        lifetime_seconds=60,
    )

    response = _exchange(proving, proving["frontend"], subject, stale)

    assert response.status_code == 400


def test_a_long_lived_assertion_is_refused(proving) -> None:
    """A long-lived delegation assertion is a standing grant in disguise."""
    subject = _obtain(proving, proving["agent"])
    long_lived = proving["agent"].delegation_assertion(
        proving["settings"],
        to="frontend",
        subject="agent",
        scope="read",
        lifetime_seconds=86_400,
    )

    response = _exchange(proving, proving["frontend"], subject, long_lived)

    assert response.status_code == 400


def test_a_server_not_requiring_proofs_refuses_one_rather_than_ignoring_it(
    multi_resource_settings,
) -> None:
    """Silently discarding a proof is how a misconfiguration goes unnoticed."""
    agent = RegisteredClient(client_id="agent")
    frontend = RegisteredClient(client_id="frontend")
    registry = ClientRegistry.from_mapping(
        {
            "clients": {
                "agent": agent.registry_entry(allowed_scopes=["read"], max_delegation_depth=0),
                "frontend": frontend.registry_entry(
                    allowed_scopes=["read"],
                    max_delegation_depth=3,
                    serves_audiences=[RESOURCE],
                ),
            }
        }
    )
    http = TestClient(
        create_app(
            settings=multi_resource_settings,
            registry=registry,
            jti_cache=JtiCache(),
            token_store=TokenStore(),
        )
    )
    body = agent.form(multi_resource_settings, grant_type="client_credentials")
    body["resource"] = RESOURCE
    subject = http.post("/token", data=body).json()["access_token"]

    body = frontend.form(multi_resource_settings, grant_type=TOKEN_EXCHANGE_GRANT)
    body.update(
        {
            "subject_token": subject,
            "subject_token_type": ACCESS_TOKEN_TYPE,
            "resource": SECOND_RESOURCE,
            "delegation_assertion": agent.delegation_assertion(
                multi_resource_settings, to="frontend", subject="agent", scope="read"
            ),
        }
    )

    response = http.post("/token", data=body)

    assert response.status_code == 400
    assert response.json()["error"] == "invalid_request"


# --- the hash link ---------------------------------------------------------------------


def test_the_chain_hash_is_the_documented_construction(proving) -> None:
    """Pin the construction, so a change to it is a deliberate decision."""
    subject = _obtain(proving, proving["agent"])
    assertion = proving["agent"].delegation_assertion(
        proving["settings"], to="frontend", subject="agent", scope="read"
    )
    token2 = _exchange(proving, proving["frontend"], subject, assertion).json()["access_token"]

    assert _claims(token2)["chain_hash"] == link_hash(None, assertion)


def test_each_link_depends_on_the_one_before_it(proving) -> None:
    """Changing an earlier hop changes every hash after it."""
    subject = _obtain(proving, proving["agent"])
    hop1 = proving["agent"].delegation_assertion(
        proving["settings"], to="frontend", subject="agent", scope="read"
    )
    token2 = _exchange(proving, proving["frontend"], subject, hop1).json()["access_token"]
    first_hash = _claims(token2)["chain_hash"]

    hop2 = proving["frontend"].delegation_assertion(
        proving["settings"],
        to="backend",
        subject="agent",
        scope="read",
        parent_hash=first_hash,
    )
    token3 = _exchange(proving, proving["backend"], token2, hop2, resource=THIRD_RESOURCE).json()[
        "access_token"
    ]

    assert _claims(token3)["chain_hash"] == link_hash(first_hash, hop2)
    # A different starting point yields a different end point.
    assert link_hash("something-else", hop2) != _claims(token3)["chain_hash"]


# --- the signature itself ------------------------------------------------------


def test_a_tampered_assertion_payload_is_refused(proving) -> None:
    """Mutation killed: removing signature verification from the hop check.

    The existing "unregistered key" test never reached the signature check — it
    was rejected earlier at `kid`, because the attacker's key id is not one of the
    delegator's. This one keeps the delegator's **real** `kid` and header, and
    rewrites only the payload, so the signature is the only thing that can refuse
    it.
    """
    subject = _obtain(proving, proving["agent"])
    valid = proving["agent"].delegation_assertion(
        proving["settings"], to="frontend", subject="agent", scope="read"
    )
    header_b64, payload_b64, signature = valid.split(".")
    claims = json.loads(base64.urlsafe_b64decode(payload_b64 + "=" * (-len(payload_b64) % 4)))
    claims["dlg"]["scope"] = "read write"
    forged_payload = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()
    forged = f"{header_b64}.{forged_payload}.{signature}"

    response = _exchange(proving, proving["frontend"], subject, forged)

    assert response.status_code == 400
    assert response.json()["error"] == "invalid_request"


def test_a_signature_from_another_key_under_the_delegators_kid_is_refused(proving) -> None:
    """Same gap from the other side: the right `kid`, the wrong signing key."""
    subject = _obtain(proving, proving["agent"])
    impostor = ECKey.generate_key("P-256", auto_kid=True)
    # Header claims the agent's real kid; the signature is the impostor's.
    forged = proving["agent"].delegation_assertion(
        proving["settings"],
        to="frontend",
        subject="agent",
        scope="read",
        key=impostor,
        header={"kid": proving["agent"].kid},
    )

    response = _exchange(proving, proving["frontend"], subject, forged)

    assert response.status_code == 400
    assert response.json()["error"] == "invalid_request"


def test_a_truncated_signature_is_refused(proving) -> None:
    subject = _obtain(proving, proving["agent"])
    valid = proving["agent"].delegation_assertion(
        proving["settings"], to="frontend", subject="agent", scope="read"
    )
    header_b64, payload_b64, _ = valid.split(".")

    response = _exchange(proving, proving["frontend"], subject, f"{header_b64}.{payload_b64}.")

    assert response.status_code == 400


def test_an_earlier_delegators_depth_cap_cannot_be_widened_downstream(proving) -> None:
    """Review 0005, finding 3.

    Only the newest assertion's `max_depth` was compared, so an agent signing
    `max_depth=1` was simply overruled by the next hop signing 9. The smallest cap
    in the chain now wins.
    """
    subject = _obtain(proving, proving["agent"])
    # The agent permits exactly one hop.
    strict = proving["agent"].delegation_assertion(
        proving["settings"], to="frontend", subject="agent", scope="read", max_depth=1
    )
    token2 = _exchange(proving, proving["frontend"], subject, strict).json()["access_token"]

    # The frontend tries to grant itself more room than the agent allowed.
    generous = proving["frontend"].delegation_assertion(
        proving["settings"],
        to="backend",
        subject="agent",
        scope="read",
        parent_hash=_claims(token2)["chain_hash"],
        max_depth=9,
    )

    response = _exchange(proving, proving["backend"], token2, generous, resource=THIRD_RESOURCE)

    assert response.status_code == 400, "a later delegator widened an earlier cap"
    assert response.json()["error"] == "invalid_request"


def test_a_generous_first_hop_still_allows_the_chain_to_grow(proving) -> None:
    """The control: the cap only bites when someone actually set it low."""
    subject = _obtain(proving, proving["agent"])
    generous = proving["agent"].delegation_assertion(
        proving["settings"], to="frontend", subject="agent", scope="read", max_depth=4
    )
    token2 = _exchange(proving, proving["frontend"], subject, generous).json()["access_token"]
    onward = proving["frontend"].delegation_assertion(
        proving["settings"],
        to="backend",
        subject="agent",
        scope="read",
        parent_hash=_claims(token2)["chain_hash"],
        max_depth=4,
    )

    response = _exchange(proving, proving["backend"], token2, onward, resource=THIRD_RESOURCE)

    assert response.status_code == 200, response.text


# --- gaps found by mutation (review 0005 follow-up) ----------------------------


def test_an_assertion_from_a_deactivated_delegator_is_refused(proving_settings) -> None:
    """Mutation killed: dropping `or not delegator.active`.

    The delegator is the previous hop's actor, which was active when *it*
    exchanged. It can be deactivated afterwards, and its outstanding grants must
    stop working.
    """
    agent = RegisteredClient(client_id="agent")
    frontend = RegisteredClient(client_id="frontend")
    live = ClientRegistry.from_mapping(
        {
            "clients": {
                "agent": agent.registry_entry(allowed_scopes=["read"], max_delegation_depth=0),
                "frontend": frontend.registry_entry(
                    allowed_scopes=["read"], max_delegation_depth=3, serves_audiences=[RESOURCE]
                ),
            }
        }
    )
    # The same keystore for both apps: a fresh one would not recognise the
    # subject token at all, and the test would pass for the wrong reason. That is
    # exactly what the first version of this test did.
    keys = KeyStore(alg="ES256", retirement_grace_seconds=3600)
    tokens, assertions = TokenStore(), AssertionStore()
    http = TestClient(
        create_app(
            settings=proving_settings,
            keystore=keys,
            registry=live,
            jti_cache=JtiCache(),
            token_store=tokens,
            assertion_store=assertions,
        )
    )
    body = agent.form(proving_settings, grant_type="client_credentials")
    body["resource"] = RESOURCE
    subject = http.post("/token", data=body).json()["access_token"]
    assertion = agent.delegation_assertion(
        proving_settings, to="frontend", subject="agent", scope="read"
    )

    # Same stores and keys, but the agent is now deactivated.
    deactivated = ClientRegistry.from_mapping(
        {
            "clients": {
                "agent": agent.registry_entry(
                    allowed_scopes=["read"], max_delegation_depth=0, active=False
                ),
                "frontend": frontend.registry_entry(
                    allowed_scopes=["read"], max_delegation_depth=3, serves_audiences=[RESOURCE]
                ),
            }
        }
    )
    http2 = TestClient(
        create_app(
            settings=proving_settings,
            keystore=keys,
            registry=deactivated,
            jti_cache=JtiCache(),
            token_store=tokens,
            assertion_store=assertions,
        )
    )
    exchange = frontend.form(proving_settings, grant_type=TOKEN_EXCHANGE_GRANT)
    exchange.update(
        {
            "subject_token": subject,
            "subject_token_type": ACCESS_TOKEN_TYPE,
            "resource": SECOND_RESOURCE,
            "delegation_assertion": assertion,
        }
    )

    response = http2.post("/token", data=exchange)

    assert response.status_code == 400, "a deactivated delegator's grant still worked"


def test_an_assertion_dated_in_the_future_is_refused(proving) -> None:
    """Mutation killed: dropping the `iat > now + skew` check.

    Close enough ahead that the expiry bound is not what refuses it.
    """
    subject = _obtain(proving, proving["agent"])
    ahead = proving["agent"].delegation_assertion(
        proving["settings"],
        to="frontend",
        subject="agent",
        scope="read",
        now=datetime.now(UTC) + timedelta(seconds=180),
        lifetime_seconds=30,
    )

    response = _exchange(proving, proving["frontend"], subject, ahead)

    assert response.status_code == 400


def test_a_long_lifetime_is_refused_even_without_an_iat(proving) -> None:
    """Mutation killed: dropping `exp > now + MAX + skew`.

    The existing long-lifetime test carries an `iat`, so the `exp - iat` branch
    refuses it and the bound against *now* is never reached. Omitting `iat`
    leaves only that bound.
    """
    subject = _obtain(proving, proving["agent"])
    unbounded = proving["agent"].delegation_assertion(
        proving["settings"],
        to="frontend",
        subject="agent",
        scope="read",
        lifetime_seconds=86_400,
        claims={"iat": OMIT},
    )

    response = _exchange(proving, proving["frontend"], subject, unbounded)

    assert response.status_code == 400


def test_a_backdated_assertion_with_a_long_span_is_refused(proving) -> None:
    """Mutation killed: dropping `exp - iat > MAX`.

    `exp` sits inside the permitted window measured from now, so only the span
    measured from `iat` can refuse this.
    """
    now = datetime.now(UTC)
    subject = _obtain(proving, proving["agent"])
    backdated = proving["agent"].delegation_assertion(
        proving["settings"],
        to="frontend",
        subject="agent",
        scope="read",
        claims={
            "iat": int((now - timedelta(seconds=400)).timestamp()),
            "exp": int((now + timedelta(seconds=100)).timestamp()),
        },
    )

    response = _exchange(proving, proving["frontend"], subject, backdated)

    assert response.status_code == 400


def test_an_oversized_assertion_is_refused(proving) -> None:
    """Mutation killed: dropping the size cap."""
    subject = _obtain(proving, proving["agent"])
    padded = proving["agent"].delegation_assertion(
        proving["settings"],
        to="frontend",
        subject="agent",
        scope="read",
        claims={"padding": "x" * 9000},
    )

    response = _exchange(proving, proving["frontend"], subject, padded)

    assert response.status_code == 400


def test_a_multi_key_delegator_must_name_the_key_that_signed(proving_settings) -> None:
    """Mutation killed: falling back to the delegator's first key when `kid` misses.

    Two registered keys, an assertion signed with the second but naming the
    first. Only checking that the named key is the one that verifies refuses it.
    """
    agent = RegisteredClient(client_id="agent")
    spare = RegisteredClient(client_id="agent")
    frontend = RegisteredClient(client_id="frontend")
    registry = ClientRegistry.from_mapping(
        {
            "clients": {
                "agent": agent.registry_entry(
                    allowed_scopes=["read"],
                    max_delegation_depth=0,
                    jwks=[agent.public_jwk, spare.public_jwk],
                ),
                "frontend": frontend.registry_entry(
                    allowed_scopes=["read"], max_delegation_depth=3, serves_audiences=[RESOURCE]
                ),
            }
        }
    )
    http = TestClient(
        create_app(
            settings=proving_settings,
            registry=registry,
            jti_cache=JtiCache(),
            token_store=TokenStore(),
            assertion_store=AssertionStore(),
        )
    )
    body = agent.form(proving_settings, grant_type="client_credentials")
    body["resource"] = RESOURCE
    subject = http.post("/token", data=body).json()["access_token"]

    # Signed by the FIRST registered key, header names the SECOND. A verifier
    # that falls back to "the delegator's first key" when the named one is not
    # found would accept this; only checking that the *named* key verifies
    # refuses it.
    forged = agent.delegation_assertion(
        proving_settings,
        to="frontend",
        subject="agent",
        scope="read",
        header={"kid": spare.kid},
    )
    exchange = frontend.form(proving_settings, grant_type=TOKEN_EXCHANGE_GRANT)
    exchange.update(
        {
            "subject_token": subject,
            "subject_token_type": ACCESS_TOKEN_TYPE,
            "resource": SECOND_RESOURCE,
            "delegation_assertion": forged,
        }
    )

    response = http.post("/token", data=exchange)

    assert response.status_code == 400


def test_an_assertion_naming_an_unregistered_kid_is_refused(proving) -> None:
    """Mutation killed: falling back to the delegator's first key when the named
    key id is not found.

    Signed with the delegator's genuine key, but the header names a key id that
    is not registered. A fallback would verify it; requiring the *named* key does
    not. The earlier version of this test named a key that *was* registered, so
    the fallback branch was never reached at all.
    """
    subject = _obtain(proving, proving["agent"])
    misnamed = proving["agent"].delegation_assertion(
        proving["settings"],
        to="frontend",
        subject="agent",
        scope="read",
        header={"kid": "not-a-registered-key-id"},
    )

    response = _exchange(proving, proving["frontend"], subject, misnamed)

    assert response.status_code == 400
    assert response.json()["error"] == "invalid_request"
