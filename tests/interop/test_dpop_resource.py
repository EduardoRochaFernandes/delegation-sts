"""The resource server's half of DPoP, checked with a library that is not ours.

A token bound to a key is only sender-constrained if the service it is *for*
asks for proof of that key on every request. ``demo/resource_server.py`` is a
reference for that check, written with PyJWT and importing nothing from
``sts``. These run a real server's tokens through it: the holder is let in, and
a copy of the token is not, however it is presented.

They are also the interoperability test for the binding itself: an independent
implementation of RFC 7638 has to arrive at the thumbprint this server wrote
into the token.
"""

from __future__ import annotations

import base64
import hashlib
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from joserfc import jwt
from joserfc.jwk import ECKey, RSAKey

from demo.resource_server import Refused, check_request, thumbprint

from ..conftest import RESOURCE, RegisteredClient  # noqa: TID252
from ..negative.test_entitlements import World  # noqa: TID252

pytestmark = pytest.mark.interop

URL = f"{RESOURCE}/items"


def _proof_for(
    client: RegisteredClient,
    token: str,
    *,
    method: str = "GET",
    url: str = URL,
    key: ECKey | RSAKey | None = None,
    signed_by: ECKey | RSAKey | None = None,
    now: datetime | None = None,
    alg: str = "ES256",
    **claims: Any,
) -> str:
    key = key or client.dpop_key
    digest = hashlib.sha256(token.encode("ascii")).digest()
    payload = {
        "jti": str(uuid.uuid4()),
        "htm": method,
        "htu": url,
        "iat": int((now or datetime.now(UTC)).timestamp()),
        "ath": base64.urlsafe_b64encode(digest).rstrip(b"=").decode(),
    } | claims
    payload = {name: value for name, value in payload.items() if value is not None}
    return jwt.encode(
        {"typ": "dpop+jwt", "alg": alg, "jwk": key.as_dict(private=False)},
        payload,
        signed_by or key,
    )


class Resource:
    """One world, one bound token for the agent, and a resource server that
    has the service's keys and remembers the proofs it has seen."""

    def __init__(self, **settings: Any) -> None:
        self.world = World(settings or None)
        self.agent = self.world.parties["agent"]
        self.service_keys = self.world.http.get("/jwks.json").json()
        self.seen: set[str] = set()
        self.token = self.issue(bound=True)

    def issue(self, *, bound: bool) -> str:
        body = self.agent.form(self.world.settings, grant_type="client_credentials")
        body["resource"] = RESOURCE
        headers = {"DPoP": self.agent.dpop_proof(self.world.settings)} if bound else {}
        response = self.world.http.post("/token", data=body, headers=headers)
        assert response.status_code == 200, response.text
        return response.json()["access_token"]

    def check(self, authorization: str | None, dpop: str | None, **options: Any) -> dict:
        options.setdefault("method", "GET")
        options.setdefault("url", URL)
        options.setdefault("audience", RESOURCE)
        return check_request(
            authorization=authorization,
            dpop=dpop,
            service_keys=self.service_keys,
            issuer=self.world.settings.issuer,
            seen_proofs=self.seen,
            **options,
        )

    def refused(self, authorization: str | None, dpop: str | None, **options: Any) -> str:
        with pytest.raises(Refused) as refusal:
            self.check(authorization, dpop, **options)
        return refusal.value.reason


@pytest.fixture
def resource() -> Resource:
    return Resource()


def test_the_holder_of_the_key_is_let_in(resource) -> None:
    claims = resource.check(f"DPoP {resource.token}", _proof_for(resource.agent, resource.token))

    assert claims["sub"] == "agent"
    assert claims["cnf"] == {"jkt": resource.agent.dpop_jkt}


def test_an_independent_thumbprint_agrees_with_the_one_in_the_token(resource) -> None:
    """RFC 7638, written out again here in ``demo/resource_server.py``."""
    for key in (ECKey.generate_key("P-256"), RSAKey.generate_key(2048)):
        assert thumbprint(key.as_dict(private=False)) == key.thumbprint()


# --- a copy of the token -----------------------------------------------------------


def test_a_copy_of_the_token_sent_as_a_bearer_token_is_refused(resource) -> None:
    """The whole point. With a bearer token this request was let in."""
    assert "presented as a bearer token" in resource.refused(f"Bearer {resource.token}", None)


def test_a_bound_token_is_refused_as_a_bearer_token_even_with_a_valid_proof(resource) -> None:
    """RFC 9449 s7.1 puts a bound token under the DPoP scheme. Letting it in
    as Bearer because a proof happened to be attached would make the downgrade
    depend on what else the request carries."""
    proof = _proof_for(resource.agent, resource.token)

    assert "presented as a bearer token" in resource.refused(f"Bearer {resource.token}", proof)


def test_a_copy_of_the_token_with_no_proof_is_refused(resource) -> None:
    assert "without a proof" in resource.refused(f"DPoP {resource.token}", None)


def test_a_copy_of_the_token_with_a_proof_from_another_key_is_refused(resource) -> None:
    thief = RegisteredClient(client_id="someone-else")

    reason = resource.refused(f"DPoP {resource.token}", _proof_for(thief, resource.token))

    assert "a key the token is not bound to" in reason


def test_a_proof_naming_the_right_key_and_signed_by_another_is_refused(resource) -> None:
    """The thief puts the holder's public key in the header and signs with
    its own."""
    forged = _proof_for(resource.agent, resource.token, signed_by=ECKey.generate_key("P-256"))

    assert "proof does not verify" in resource.refused(f"DPoP {resource.token}", forged)


def test_a_proof_made_for_another_token_is_refused(resource) -> None:
    """A proof captured from one request cannot carry a different token."""
    other = resource.issue(bound=True)

    reason = resource.refused(f"DPoP {resource.token}", _proof_for(resource.agent, other))

    assert "made for another token" in reason


def test_a_proof_with_no_token_hash_is_refused(resource) -> None:
    """A proof made for the token endpoint has none, and is not one for here."""
    proof = _proof_for(resource.agent, resource.token, ath=None)

    assert "made for another token" in resource.refused(f"DPoP {resource.token}", proof)


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ({"method": "POST"}, "another method"),
        ({"url": f"{RESOURCE}/other"}, "another address"),
        ({"url": "https://api.example.org/inventory/items"}, "another address"),
    ],
    ids=["another method", "another path", "another host"],
)
def test_a_proof_captured_from_one_request_does_not_work_for_another(
    resource, change, reason
) -> None:
    proof = _proof_for(resource.agent, resource.token, **change)

    assert reason in resource.refused(f"DPoP {resource.token}", proof)


def test_a_proof_is_good_for_one_request(resource) -> None:
    proof = _proof_for(resource.agent, resource.token)

    resource.check(f"DPoP {resource.token}", proof)

    assert "used before" in resource.refused(f"DPoP {resource.token}", proof)


@pytest.mark.parametrize("age", [200, -200], ids=["too old", "from the future"])
def test_a_proof_is_good_only_for_a_short_time(resource, age) -> None:
    proof = _proof_for(
        resource.agent, resource.token, now=datetime.now(UTC) - timedelta(seconds=age)
    )

    assert "too old, or from the future" in resource.refused(f"DPoP {resource.token}", proof)


def test_a_client_whose_clock_runs_a_little_ahead_is_not_refused(resource) -> None:
    """The JWT library refuses any `iat` in the future, to the second. The
    token service allows a minute, and a resource server has to as well."""
    ahead = datetime.now(UTC) + timedelta(seconds=40)

    claims = resource.check(
        f"DPoP {resource.token}", _proof_for(resource.agent, resource.token, now=ahead)
    )

    assert claims["sub"] == "agent"


def test_a_proof_that_is_not_a_dpop_proof_is_refused(resource) -> None:
    """The client's own assertion for the token endpoint, for instance."""
    assertion = resource.agent.assertion(resource.world.settings)

    assert "not a DPoP proof" in resource.refused(f"DPoP {resource.token}", assertion)


def test_a_proof_that_carries_a_private_key_is_refused(resource) -> None:
    leaked = jwt.encode(
        {"typ": "dpop+jwt", "alg": "ES256", "jwk": resource.agent.dpop_key.as_dict(private=True)},
        {"jti": "x", "htm": "GET", "htu": URL, "iat": int(datetime.now(UTC).timestamp())},
        resource.agent.dpop_key,
    )

    assert "a private one" in resource.refused(f"DPoP {resource.token}", leaked)


# --- the token itself ---------------------------------------------------------------


def test_a_token_for_another_resource_is_refused(resource) -> None:
    proof = _proof_for(resource.agent, resource.token)

    reason = resource.refused(
        f"DPoP {resource.token}", proof, audience="https://api.example.com/orders"
    )

    assert "token does not verify" in reason


def test_a_token_from_another_service_is_refused(resource) -> None:
    elsewhere = Resource()

    reason = resource.refused(
        f"DPoP {elsewhere.token}", _proof_for(elsewhere.agent, elsewhere.token)
    )

    assert "not signed with one of the service's keys" in reason


def test_something_that_is_not_an_access_token_is_refused(resource) -> None:
    assertion = resource.agent.assertion(resource.world.settings)

    assert "not an access token" in resource.refused(f"DPoP {assertion}", None)


@pytest.mark.parametrize("authorization", [None, "", "DPoP", "Basic abc", "DPoP  "])
def test_a_request_with_no_token_is_refused(resource, authorization) -> None:
    assert "no access token" in resource.refused(authorization, None)


# --- bearer tokens, for a resource that still takes them ----------------------------


def test_a_bearer_token_is_still_a_bearer_token(resource) -> None:
    bearer = resource.issue(bound=False)

    assert resource.check(f"Bearer {bearer}", None)["sub"] == "agent"


def test_a_resource_can_refuse_bearer_tokens_altogether(resource) -> None:
    bearer = resource.issue(bound=False)

    reason = resource.refused(f"Bearer {bearer}", None, require_bound=True)

    assert "only tokens bound to a key" in reason


def test_a_bearer_token_cannot_be_dressed_up_as_a_bound_one(resource) -> None:
    """Nothing is gained by it, and a resource that logs the scheme would
    record a constraint that was never there."""
    bearer = resource.issue(bound=False)

    assert "presented as a DPoP one" in resource.refused(f"DPoP {bearer}", None)
    assert "presented as a DPoP one" in resource.refused(
        f"Bearer {bearer}", _proof_for(resource.agent, bearer)
    )


def test_an_rs256_deployment_and_an_rsa_proof_key_work_end_to_end() -> None:
    """The other algorithm, for the service's key and for the client's."""
    resource = Resource(signing_alg="RS256")
    resource.agent.dpop_key = RSAKey.generate_key(2048)
    body = resource.agent.form(resource.world.settings, grant_type="client_credentials")
    body["resource"] = RESOURCE
    proof = resource.agent.dpop_proof(resource.world.settings, header={"alg": "RS256"})
    token = resource.world.http.post("/token", data=body, headers={"DPoP": proof}).json()[
        "access_token"
    ]

    claims = resource.check(f"DPoP {token}", _proof_for(resource.agent, token, alg="RS256"))

    assert claims["cnf"] == {"jkt": resource.agent.dpop_key.thumbprint()}


# --- what the adversarial review of this phase found ---------------------------------


def _claims_of(token: str) -> dict[str, Any]:
    import json

    payload = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


def _signed_by_the_service(resource: Resource, **changes: Any) -> str:
    """The bound token's claims, changed, and signed with the service's real
    key: so that only the check under test can be what refuses it."""
    signing = resource.world.keystore.signing_material()
    claims = _claims_of(resource.token) | changes
    claims = {name: value for name, value in claims.items() if value is not None}
    return jwt.encode(
        {"alg": signing.alg, "kid": signing.kid, "typ": "at+jwt"}, claims, signing.private_key
    )


def test_a_token_the_service_signed_for_another_issuer_is_refused(resource) -> None:
    """Refused by the issuer, not merely by an unknown key."""
    other = _signed_by_the_service(resource, iss="https://another.example")

    reason = resource.refused(f"DPoP {other}", _proof_for(resource.agent, other))

    assert "token does not verify" in reason
    assert "issuer" in reason.lower()


def test_an_expired_token_is_refused_by_the_clock_the_caller_gave(resource) -> None:
    """`now` used to be applied to the proof and not to the token, so a token
    an hour past its expiry by that clock was let in."""
    later = datetime.now(UTC) + timedelta(hours=1)
    proof = _proof_for(resource.agent, resource.token, now=later)

    assert "token has expired" in resource.refused(f"DPoP {resource.token}", proof, now=later)


def test_a_token_dated_in_the_future_is_refused(resource) -> None:
    earlier = datetime.now(UTC) - timedelta(hours=1)
    proof = _proof_for(resource.agent, resource.token, now=earlier)

    reason = resource.refused(f"DPoP {resource.token}", proof, now=earlier)

    assert "dated in the future" in reason


@pytest.mark.parametrize("cnf", [{}, {"jkt": 7}, {"jkt": ""}, "a string", ["jkt"]])
def test_a_binding_the_server_cannot_read_is_not_a_bearer_token(resource, cnf) -> None:
    """Treating it as absent would let a token through on the weaker terms."""
    odd = _signed_by_the_service(resource, cnf=cnf)

    assert "cannot read" in resource.refused(f"Bearer {odd}", None)
    assert "cannot read" in resource.refused(f"DPoP {odd}", _proof_for(resource.agent, odd))


def test_a_proof_for_the_same_address_over_another_scheme_is_refused(resource) -> None:
    proof = _proof_for(resource.agent, resource.token, url=URL.replace("https://", "http://"))

    assert "another address" in resource.refused(f"DPoP {resource.token}", proof)


@pytest.mark.parametrize(
    "url",
    [
        URL.replace("https://", "https://user@"),
        " " + URL,
        URL + "\n",
        URL.replace("example", "exam\tple"),
    ],
    ids=["a user in it", "a leading space", "a trailing line break", "a tab in the host"],
)
def test_a_proof_whose_address_is_not_quite_an_address_is_refused(resource, url) -> None:
    proof = _proof_for(resource.agent, resource.token, url=url)

    assert "another address" in resource.refused(f"DPoP {resource.token}", proof)


@pytest.mark.parametrize("own_address", ["/items", "items", "", "urn:x", "ws://h/items"])
def test_a_server_that_does_not_know_its_own_address_lets_nobody_in(resource, own_address) -> None:
    """Handed a bare path, as a framework's `request.path` would be, both sides
    of the comparison parsed to nothing, and nothing equalled nothing: a proof
    for any unparseable address was let in."""
    for claimed in ("/somewhere-else", own_address, "urn:x"):
        proof = _proof_for(resource.agent, resource.token, url=claimed)

        reason = resource.refused(f"DPoP {resource.token}", proof, url=own_address)

        assert "not told its own address" in reason


@pytest.mark.parametrize(("ahead", "let_in"), [(40, True), (59, True), (90, False), (150, False)])
def test_how_far_ahead_a_clients_clock_may_run(resource, ahead, let_in) -> None:
    """A minute, as at the token service. Not two and a half."""
    proof = _proof_for(
        resource.agent, resource.token, now=datetime.now(UTC) + timedelta(seconds=ahead)
    )

    if let_in:
        assert resource.check(f"DPoP {resource.token}", proof)["sub"] == "agent"
    else:
        assert "from the future" in resource.refused(f"DPoP {resource.token}", proof)


@pytest.mark.parametrize(
    ("jti", "reason"),
    [
        ("", "no usable jti"),
        ("x" * 129, "no usable jti"),
        # The JWT library refuses these itself, before this function's own check.
        (7, "proof does not verify"),
        (["a"], "proof does not verify"),
    ],
    ids=["empty", "too long", "a number", "a list"],
)
def test_a_proof_identifier_that_is_not_one_is_refused(resource, jti, reason) -> None:
    proof = _proof_for(resource.agent, resource.token, jti=jti)

    assert reason in resource.refused(f"DPoP {resource.token}", proof)


def test_a_proof_whose_creation_time_is_not_a_number_is_refused(resource) -> None:
    proof = _proof_for(resource.agent, resource.token, iat=True)

    assert "no usable iat" in resource.refused(f"DPoP {resource.token}", proof)


def test_a_proof_is_judged_by_when_it_was_made_and_by_nothing_else_it_says(resource) -> None:
    """A proof has no expiry of its own. One that carries `exp` or `nbf`
    anyway was being judged on them by the library, to the second: a client 30
    seconds ahead that also set `nbf` was refused."""
    ahead = datetime.now(UTC) + timedelta(seconds=30)
    with_nbf = _proof_for(resource.agent, resource.token, now=ahead, nbf=int(ahead.timestamp()))
    with_old_exp = _proof_for(
        resource.agent,
        resource.token,
        exp=int((datetime.now(UTC) - timedelta(hours=1)).timestamp()),
    )

    assert resource.check(f"DPoP {resource.token}", with_nbf)["sub"] == "agent"
    assert resource.check(f"DPoP {resource.token}", with_old_exp)["sub"] == "agent"
