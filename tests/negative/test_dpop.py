"""DPoP at the token endpoint (RFC 9449): what is refused, and what is bound.

Every token this server issued used to be a bearer token. A client can now
send a DPoP proof with a token request, and the token it gets back is bound to
the proof's key. RFC 9449 s4.3 lists twelve checks a receiving server MUST
make; each test below is named for the one it exercises and is built from a
proof that is correct in every other respect.

``docs/adr/0014-sender-constrained-tokens.md`` has the decisions, and
``tests/interop/test_dpop_resource.py`` the resource server's half.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from joserfc import jwt
from joserfc.jwk import ECKey, OctKey, RSAKey

from sts.config import TOKEN_EXCHANGE_GRANT, Settings
from sts.dpop import InvalidDPoPProof, consume_dpop_proof, verify_dpop_proof
from sts.errors import TemporarilyUnavailable
from sts.jose import UnusableKey, read_public_key
from sts.metadata import ACCESS_TOKEN_TYPE
from sts.replay import JtiCache

from ..chains import claims_of  # noqa: TID252
from ..conftest import OMIT, RegisteredClient, with_header  # noqa: TID252
from .test_entitlements import R1, R2, R3, World

pytestmark = pytest.mark.negative


def _request(world: World, who: str, proof: Any = None, resource: str = R1, headers=None):
    body = world.parties[who].form(world.settings, grant_type="client_credentials")
    body["resource"] = resource
    if headers is None:
        headers = {} if proof is None else {"DPoP": proof}
    return world.http.post("/token", data=body, headers=headers)


def _proof(world: World, who: str = "agent", **overrides: Any) -> str:
    return world.parties[who].dpop_proof(world.settings, **overrides)


def _refused(response) -> None:
    assert response.status_code == 400, response.text
    assert response.json()["error"] == "invalid_dpop_proof"


def _reasons(caplog) -> list[str]:
    return [
        part.split("=", 1)[1]
        for record in caplog.records
        if record.name == "sts.audit"
        for part in record.getMessage().split()
        if part.startswith("reason=")
    ]


# --- the binding -------------------------------------------------------------------


def test_a_token_requested_with_a_proof_is_bound_to_the_proofs_key() -> None:
    world = World()
    agent = world.parties["agent"]

    response = _request(world, "agent", _proof(world))

    assert response.status_code == 200, response.text
    body = response.json()
    # RFC 9449 s5: token_type DPoP "MUST be included".
    assert body["token_type"] == "DPoP"
    claims = claims_of(body["access_token"])
    assert claims["cnf"] == {"jkt": agent.dpop_jkt}


def test_the_thumbprint_in_the_token_is_rfc_7638_computed_independently() -> None:
    """Not the library's own answer compared with itself."""
    world = World()
    jwk = world.parties["agent"].dpop_key.as_dict(private=False)
    canonical = json.dumps(
        {name: jwk[name] for name in ("crv", "kty", "x", "y")}, separators=(",", ":")
    )
    expected = (
        base64.urlsafe_b64encode(hashlib.sha256(canonical.encode()).digest()).rstrip(b"=").decode()
    )

    token = _request(world, "agent", _proof(world)).json()["access_token"]

    assert claims_of(token)["cnf"]["jkt"] == expected


def test_without_a_proof_the_token_is_a_bearer_token_as_before() -> None:
    world = World()

    body = _request(world, "agent").json()

    assert body["token_type"] == "Bearer"
    assert "cnf" not in claims_of(body["access_token"])


def test_introspection_says_what_a_token_is_bound_to() -> None:
    """RFC 9449 s6.2: the resource server validates the binding itself, with this."""
    world = World(frontend={"may_introspect_audiences": [R1]})
    bound = _request(world, "agent", _proof(world)).json()["access_token"]
    bearer = _request(world, "agent").json()["access_token"]

    seen = world.introspect("frontend", bound)
    assert seen["token_type"] == "DPoP"
    assert seen["cnf"] == {"jkt": world.parties["agent"].dpop_jkt}

    plain = world.introspect("frontend", bearer)
    assert plain["token_type"] == "Bearer"
    assert "cnf" not in plain


def test_the_metadata_says_dpop_is_supported_and_with_which_algorithms() -> None:
    metadata = World().http.get("/.well-known/oauth-authorization-server").json()

    assert metadata["dpop_signing_alg_values_supported"] == ["ES256", "RS256"]


def test_an_rsa_proof_key_binds_as_well() -> None:
    world = World()
    world.parties["agent"].dpop_key = RSAKey.generate_key(2048)

    response = _request(world, "agent", _proof(world, header={"alg": "RS256"}))

    assert response.status_code == 200, response.text
    assert claims_of(response.json()["access_token"])["cnf"]["jkt"] == (
        world.parties["agent"].dpop_key.thumbprint()
    )


# --- s4.3, check by check ---------------------------------------------------------


def test_check_1_two_dpop_header_fields_are_refused() -> None:
    world = World()
    headers = [("DPoP", _proof(world)), ("DPoP", _proof(world))]

    _refused(_request(world, "agent", headers=headers))


@pytest.mark.parametrize(
    "value",
    ["not-a-jwt", "a.b", "a.b.c.d", "....", " ", "e30.e30.", "{}"],
)
def test_check_2_something_that_is_not_one_well_formed_jwt_is_refused(value) -> None:
    world = World()

    _refused(_request(world, "agent", value))


def test_check_2_two_proofs_folded_into_one_header_by_a_proxy_are_refused() -> None:
    world = World()

    _refused(_request(world, "agent", f"{_proof(world)}, {_proof(world)}"))


@pytest.mark.parametrize("claim", ["jti", "htm", "htu", "iat"])
def test_check_3_every_required_claim_has_to_be_there(claim) -> None:
    world = World()

    _refused(_request(world, "agent", _proof(world, claims={claim: OMIT})))


@pytest.mark.parametrize("typ", ["JWT", "at+jwt", "dlg+jwt", "client-authentication+jwt", OMIT])
def test_check_4_only_a_dpop_proof_is_a_dpop_proof(typ) -> None:
    """A client assertion, an access token or a hop assertion, signed by the
    right key and carrying the right claims, is still not a proof."""
    world = World()

    _refused(_request(world, "agent", _proof(world, header={"typ": typ})))


def test_check_5_a_symmetric_algorithm_is_refused() -> None:
    """Sign with a shared secret and put the real public key in the header."""
    world = World()
    agent = world.parties["agent"]
    forged = jwt.encode(
        {"typ": "dpop+jwt", "alg": "HS256", "jwk": agent.dpop_key.as_dict(private=False)},
        {
            "jti": str(uuid.uuid4()),
            "htm": "POST",
            "htu": world.settings.token_endpoint,
            "iat": int(datetime.now(UTC).timestamp()),
        },
        OctKey.import_key("a-secret-the-attacker-chose-0123456789"),
        algorithms=["HS256"],
    )

    _refused(_request(world, "agent", forged))


def test_check_5_the_algorithm_none_is_refused() -> None:
    world = World()
    agent = world.parties["agent"]

    def b64(data: dict[str, Any]) -> str:
        return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()

    header = b64({"typ": "dpop+jwt", "alg": "none", "jwk": agent.dpop_key.as_dict(private=False)})
    payload = b64(
        {
            "jti": "x",
            "htm": "POST",
            "htu": world.settings.token_endpoint,
            "iat": int(datetime.now(UTC).timestamp()),
        }
    )

    _refused(_request(world, "agent", f"{header}.{payload}."))


def test_check_5_an_algorithm_that_does_not_fit_the_key_is_refused() -> None:
    world = World()
    rsa = RSAKey.generate_key(2048)
    proof = _proof(world, header={"alg": "RS256"}, key=rsa)  # an EC jwk, an RSA signature

    _refused(_request(world, "agent", proof))


def test_check_6_the_signature_has_to_be_by_the_key_in_the_header() -> None:
    """The header says one key; someone else's signed it."""
    world = World()

    _refused(_request(world, "agent", _proof(world, key=ECKey.generate_key("P-256"))))


@pytest.mark.parametrize(
    "header", [{"crit": ["b64"], "b64": True}, {"crit": []}, {"crit": ["x"], "x": 1}]
)
def test_a_proof_that_asks_for_an_extension_is_refused(header, caplog) -> None:
    """RFC 7515 s4.1.11, for the third kind of JWT this server reads."""
    world = World()
    key = world.parties["agent"].dpop_key

    with caplog.at_level(logging.INFO, logger="sts.audit"):
        _refused(_request(world, "agent", with_header(_proof(world), key, **header)))

    assert _reasons(caplog) == ["dpop_crit_unsupported"]


def test_check_6_a_proof_altered_after_signing_is_refused() -> None:
    world = World()
    header, payload, signature = _proof(world).split(".")
    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    claims["htu"] = world.settings.token_endpoint + "/elsewhere"
    altered = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()

    _refused(_request(world, "agent", f"{header}.{altered}.{signature}"))


def test_check_7_a_proof_that_carries_its_private_key_is_refused() -> None:
    """It verifies, and it has just published the key the token would be bound to."""
    world = World()
    private = world.parties["agent"].dpop_key.as_dict(private=True)

    _refused(_request(world, "agent", _proof(world, header={"jwk": private})))


@pytest.mark.parametrize(
    "jwk",
    [
        OMIT,
        {},
        {"kty": "oct", "k": "c2VjcmV0"},
        {"kty": "EC", "crv": "P-384", "x": "AA", "y": "AA"},
        {"kty": "OKP", "crv": "Ed25519", "x": "AA"},
    ],
    ids=["none", "empty", "symmetric", "another curve", "another key type"],
)
def test_check_7_a_header_with_no_usable_public_key_is_refused(jwk) -> None:
    world = World()

    _refused(_request(world, "agent", _proof(world, header={"jwk": jwk})))


def test_check_7_a_key_that_is_not_a_json_object_is_refused() -> None:
    """Written by hand: no JOSE library will produce this header."""
    world = World()

    def b64(data: dict[str, Any]) -> str:
        return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()

    for jwk in ("a string", 7, ["kty", "EC"], None):
        header = b64({"typ": "dpop+jwt", "alg": "ES256", "jwk": jwk})
        payload = b64(
            {
                "jti": "x",
                "htm": "POST",
                "htu": world.settings.token_endpoint,
                "iat": int(datetime.now(UTC).timestamp()),
            }
        )
        _refused(_request(world, "agent", f"{header}.{payload}.c2lnbmF0dXJl"))


def _with_a_weak_rsa_key(client: RegisteredClient, settings: Settings) -> str:
    import warnings

    with warnings.catch_warnings():
        # The JOSE library warns about a key this size; so does this server, by
        # refusing it. The suite turns warnings into errors.
        warnings.simplefilter("ignore")
        client.dpop_key = RSAKey.generate_key(1024)
        return client.dpop_proof(settings, header={"alg": "RS256"})


def test_a_proof_key_too_small_to_trust_is_refused() -> None:
    world = World()

    _refused(_request(world, "agent", _with_a_weak_rsa_key(world.parties["agent"], world.settings)))


def test_a_small_proof_key_is_refused_for_its_size_and_not_for_something_else() -> None:
    settings = Settings(issuer="http://localhost:8000")
    proof = _with_a_weak_rsa_key(RegisteredClient(client_id="agent"), settings)

    with pytest.raises(InvalidDPoPProof) as refused:
        verify_dpop_proof(
            header_values=[proof],
            method="POST",
            endpoint=settings.token_endpoint,
            settings=settings,
            now=datetime.now(UTC),
        )

    assert refused.value.reason_code == "dpop_jwk_too_small"


def test_an_rsa_4096_proof_is_not_too_large_to_read() -> None:
    """The JOSE library's default allows a 512-byte header, which an RSA key
    in the header does not fit. Every RS256 proof was refused as malformed."""
    world = World()
    world.parties["agent"].dpop_key = RSAKey.generate_key(4096)

    response = _request(world, "agent", _proof(world, header={"alg": "RS256"}))

    assert response.status_code == 200, response.text


@pytest.mark.parametrize("htm", ["GET", "post", "PUT", "", 7, OMIT])
def test_check_8_a_proof_for_another_method_is_refused(htm) -> None:
    world = World()

    _refused(_request(world, "agent", _proof(world, claims={"htm": htm})))


@pytest.mark.parametrize(
    "htu",
    [
        "http://localhost:8000/introspect",
        "http://localhost:8000/token/",
        "http://localhost:8001/token",
        "https://localhost:8000/token",
        "http://attacker.example/token",
        "http://user@localhost:8000/token",
        "http://localhost:8000",
        "/token",
        "",
        7,
    ],
)
def test_check_9_a_proof_for_another_address_is_refused(htu) -> None:
    """Another endpoint of this server, another port, another scheme, another
    host: a proof stolen from one cannot be replayed at the other."""
    world = World()

    _refused(_request(world, "agent", _proof(world, claims={"htu": htu})))


@pytest.mark.parametrize(
    "htu",
    [
        "http://localhost:8000/token?anything=here",
        "http://localhost:8000/token#fragment",
        "HTTP://LOCALHOST:8000/token",
    ],
    ids=["a query", "a fragment", "scheme and host in capitals"],
)
def test_check_9_query_fragment_and_case_of_the_host_do_not_matter(htu) -> None:
    """ "Ignoring any query and fragment parts", and with the normalisation
    the RFC says a server SHOULD apply, so that a genuine client is not
    refused for how its HTTP library spells a URL."""
    world = World()

    assert _request(world, "agent", _proof(world, claims={"htu": htu})).status_code == 200


def test_check_9_a_default_port_is_the_same_as_no_port() -> None:
    from sts.dpop import _same_target

    assert _same_target("https://sts.example.com:443/token", "https://sts.example.com/token")
    assert _same_target("http://sts.example.com/token", "http://sts.example.com:80/token")
    assert not _same_target("https://sts.example.com:8443/token", "https://sts.example.com/token")
    assert not _same_target("https://sts.example.com:99999/token", "https://sts.example.com/token")
    assert not _same_target("ftp://sts.example.com/token", "ftp://sts.example.com/token")


@pytest.mark.parametrize(
    ("age", "accepted"),
    [(0, True), (30, True), (110, True), (130, False), (-50, True), (-70, False)],
    ids=[
        "just made",
        "30 seconds old",
        "inside the window with the clock tolerance",
        "too old",
        "a client clock 50 seconds ahead",
        "from the future",
    ],
)
def test_check_11_a_proof_is_accepted_only_for_a_short_time_after_it_was_made(
    age, accepted
) -> None:
    """Sixty seconds, and sixty of clock tolerance on either side."""
    world = World()
    made = datetime.now(UTC) - timedelta(seconds=age)

    response = _request(world, "agent", _proof(world, now=made))

    assert (response.status_code == 200) is accepted, response.text
    if not accepted:
        _refused(response)


@pytest.mark.parametrize(
    "iat",
    ['"now"', "true", "null", "[1]", "1e400", "-1e400", "1" + "0" * 400, "{}"],
    ids=[
        "a string",
        "true",
        "null",
        "a list",
        "infinity",
        "minus infinity",
        "a 400-digit integer",
        "an object",
    ],
)
def test_check_11_a_creation_time_that_is_not_a_time_is_refused(iat) -> None:
    """Over HTTP, with the payload written by hand: no JOSE library will write
    an infinite or a 400-digit `iat`, and JSON will carry both."""
    from joserfc import jws

    world = World()
    agent = world.parties["agent"]
    payload = (
        '{"jti":"x","htm":"POST","htu":"' + world.settings.token_endpoint + '","iat":' + iat + "}"
    )
    proof = jws.serialize_compact(
        {"typ": "dpop+jwt", "alg": "ES256", "jwk": agent.dpop_key.as_dict(private=False)},
        payload.encode(),
        agent.dpop_key,
    )

    _refused(_request(world, "agent", proof))


def test_an_identifier_that_cannot_be_written_down_is_refused_and_does_not_crash() -> None:
    """JSON can carry half of a surrogate pair. The identifier is remembered
    as bytes, and this one has none: it used to be an HTTP 500."""
    from joserfc import jws

    world = World()
    agent = world.parties["agent"]
    payload = (
        '{"jti":"abc\\ud800","htm":"POST","htu":"'
        + world.settings.token_endpoint
        + '","iat":'
        + str(int(datetime.now(UTC).timestamp()))
        + "}"
    )
    proof = jws.serialize_compact(
        {"typ": "dpop+jwt", "alg": "ES256", "jwk": agent.dpop_key.as_dict(private=False)},
        payload.encode(),
        agent.dpop_key,
    )

    _refused(_request(world, "agent", proof))


@pytest.mark.parametrize("jti", ["", 7, ["a"], "x" * 129])
def test_an_identifier_that_is_not_one_is_refused(jti) -> None:
    world = World()

    _refused(_request(world, "agent", _proof(world, claims={"jti": jti})))


def test_a_proof_larger_than_any_real_one_is_refused() -> None:
    """Too much payload, and too much header: neither is read."""
    world = World()
    jwk = world.parties["agent"].dpop_key.as_dict(private=False)

    _refused(_request(world, "agent", _proof(world, claims={"padding": "x" * 3000})))
    _refused(_request(world, "agent", _proof(world, header={"jwk": jwk | {"padding": "x" * 5000}})))
    # The control: a little extra in either place is not what refuses a proof.
    assert _request(world, "agent", _proof(world, claims={"note": "x" * 100})).status_code == 200


def test_the_reason_logged_for_a_refused_key_is_the_true_one(caplog) -> None:
    """An algorithm the server does not take, a key of the wrong type for the
    algorithm, and a curve it does not use are each refused in the end by the
    signature check if nothing earlier names them. An operator reading the log
    should be told which it was."""
    world = World()
    ec = world.parties["agent"].dpop_key
    rsa, p384 = RSAKey.generate_key(2048), ECKey.generate_key("P-384")

    def proof(alg: str, shown, signed_by) -> str:
        """A proof saying `alg`, showing one key and signed by another or the same."""
        return jwt.encode(
            {"typ": "dpop+jwt", "alg": alg, "jwk": shown.as_dict(private=False)},
            {
                "jti": str(uuid.uuid4()),
                "htm": "POST",
                "htu": world.settings.token_endpoint,
                "iat": int(datetime.now(UTC).timestamp()),
            },
            signed_by,
            algorithms=[alg],
        )

    with caplog.at_level(logging.INFO, logger="sts.audit"):
        _request(world, "agent", proof("PS256", rsa, rsa))  # genuine, and not accepted here
        _request(world, "agent", proof("ES384", p384, p384))  # likewise
        _request(world, "agent", proof("ES256", rsa, ec))  # says EC, shows an RSA key
        _request(world, "agent", proof("RS256", ec, rsa))  # says RSA, shows an EC key
        _request(world, "agent", proof("ES256", p384, ec))  # the right type, another curve

    assert _reasons(caplog) == [
        "dpop_alg_unsupported",
        "dpop_alg_unsupported",
        "dpop_jwk_alg_mismatch",
        "dpop_jwk_alg_mismatch",
        "dpop_jwk_curve",
    ]


# --- replay (s11.1) --------------------------------------------------------------


def test_a_proof_works_once() -> None:
    world = World()
    proof = _proof(world)

    assert _request(world, "agent", proof).status_code == 200
    _refused(_request(world, "agent", proof))


def test_a_proof_is_remembered_for_as_long_as_it_would_be_accepted() -> None:
    """Checked on the function, where time can be set: forgotten one second
    before its window closed, a proof could be used a second time."""
    settings = Settings(issuer="http://localhost:8000")
    client = RegisteredClient(client_id="agent")
    cache = JtiCache()
    made = datetime.now(UTC)
    proof = verify_dpop_proof(
        header_values=[client.dpop_proof(settings, now=made)],
        method="POST",
        endpoint=settings.token_endpoint,
        settings=settings,
        now=made,
    )
    assert proof is not None
    last_accepted = made + timedelta(
        seconds=settings.dpop_proof_max_age_seconds + settings.clock_skew_seconds
    )

    def use(at: datetime) -> None:
        consume_dpop_proof(proof, client_id="agent", jti_cache=cache, settings=settings, now=at)

    use(made)
    with pytest.raises(InvalidDPoPProof):
        use(last_accepted - timedelta(seconds=1))
    # After that moment the proof itself is too old to pass verification, so
    # nothing is lost by forgetting it.
    with pytest.raises(InvalidDPoPProof):
        verify_dpop_proof(
            header_values=[client.dpop_proof(settings, now=made)],
            method="POST",
            endpoint=settings.token_endpoint,
            settings=settings,
            now=last_accepted + timedelta(seconds=1),
        )


def test_proofs_are_counted_against_the_client_that_authenticated() -> None:
    """A proof's key is whatever the caller just generated. A quota per key
    would be a quota per nothing: one client could fill the cache for all.
    And it is the *same* count as the client's own assertions, not a second
    allowance on top of it."""
    world = World()
    cache = world.http.app.state.jti_cache

    _request(world, "agent")
    without_a_proof = cache.count_for("agent")
    assert without_a_proof == 1

    for _ in range(3):
        world.parties["agent"].dpop_key = ECKey.generate_key("P-256")
        assert _request(world, "agent", _proof(world)).status_code == 200

    # Each of those cost one assertion and one proof.
    assert cache.count_for("agent") == without_a_proof + 6
    assert cache.count_for("frontend") == 0
    assert cache.count_for("dpop:") == 0


def test_a_client_at_its_allowance_harms_only_itself() -> None:
    from sts.replay import JtiCache as Cache

    settings = Settings(issuer="http://localhost:8000")
    cache = Cache(max_entries=100, max_entries_per_client=3)
    made = datetime.now(UTC)

    def spend(client: RegisteredClient) -> None:
        proof = verify_dpop_proof(
            header_values=[client.dpop_proof(settings, now=made)],
            method="POST",
            endpoint=settings.token_endpoint,
            settings=settings,
            now=made,
        )
        assert proof is not None
        consume_dpop_proof(
            proof, client_id=client.client_id, jti_cache=cache, settings=settings, now=made
        )

    greedy, other = RegisteredClient(client_id="greedy"), RegisteredClient(client_id="other")
    for _ in range(3):
        spend(greedy)
    with pytest.raises(TemporarilyUnavailable) as full:
        spend(greedy)
    assert full.value.reason_code == "dpop_replay_cache_full"
    spend(other)  # unaffected


def test_a_proof_one_client_has_used_does_not_work_for_another() -> None:
    """Proofs were remembered per client. The frontend, replaying a proof the
    agent had already spent, was issued a token bound to the agent's key."""
    world = World()
    spent = _proof(world, "agent")
    assert _request(world, "agent", spent).status_code == 200

    _refused(_request(world, "frontend", spent))


def test_the_same_identifier_under_two_keys_of_one_client_is_two_proofs() -> None:
    """An identifier is unique for its key. This is the same client twice, so
    that nothing but the key can be what tells the two apart."""
    world = World()
    shared = {"jti": "the-same-identifier"}

    assert _request(world, "agent", _proof(world, claims=shared)).status_code == 200
    world.parties["agent"].dpop_key = ECKey.generate_key("P-256")
    assert _request(world, "agent", _proof(world, claims=shared)).status_code == 200
    # And the same identifier under the same key, a second time, is a replay.
    _refused(_request(world, "agent", _proof(world, claims=shared)))


def test_a_client_id_cannot_be_registered_in_the_namespace_proofs_are_counted_in() -> None:
    from sts.clients import ClientRegistry, ClientRegistryError

    entry = RegisteredClient(client_id="dpop:agent").registry_entry()

    with pytest.raises(ClientRegistryError, match="reserved"):
        ClientRegistry.from_mapping({"clients": {"dpop:agent": entry}})


def test_nobody_who_has_not_authenticated_can_make_the_server_check_a_proof() -> None:
    """Proofs are looked at after authentication, so an outsider cannot fill
    the cache or spend the server's time on signatures."""
    world = World()
    cache = world.http.app.state.jti_cache
    before = len(cache)

    response = world.http.post(
        "/token",
        data={"grant_type": "client_credentials", "resource": R1},
        headers={"DPoP": _proof(world)},
    )

    assert response.json()["error"] != "invalid_dpop_proof"
    assert len(cache) == before


# --- when a proof is required -------------------------------------------------------


def test_a_client_that_always_uses_dpop_is_refused_without_a_proof() -> None:
    """RFC 9449 s5.2: "MUST reject token requests from the client that do not
    contain the DPoP header". Such a client can never hold a bearer token."""
    world = World(agent={"dpop_bound_access_tokens": True})

    _refused(_request(world, "agent"))
    assert _request(world, "agent", _proof(world)).json()["token_type"] == "DPoP"
    # Nobody else's requirement.
    assert _request(world, "frontend").json()["token_type"] == "Bearer"


def test_a_deployment_can_require_a_proof_from_everyone() -> None:
    world = World({"require_dpop": True})

    for who in ("agent", "frontend"):
        _refused(_request(world, who))
        assert _request(world, who, _proof(world, who)).json()["token_type"] == "DPoP"


@pytest.mark.parametrize("value", ["true", 1, None, [True]])
def test_the_registry_flag_is_a_real_boolean(value) -> None:
    from sts.clients import ClientRegistryError

    with pytest.raises(ClientRegistryError, match="dpop_bound_access_tokens"):
        World(agent={"dpop_bound_access_tokens": value})


def test_how_long_a_proof_is_accepted_cannot_be_set_to_something_unsafe() -> None:
    for seconds in (0, -1, 301, 86400):
        with pytest.raises(ValueError, match="dpop_proof_max_age_seconds"):
            Settings(issuer="http://localhost:8000", dpop_proof_max_age_seconds=seconds)


# --- down a chain --------------------------------------------------------------------


def _exchange(world: World, who: str, subject: str, proof: str | None, resource: str, dpop=None):
    body = world.parties[who].form(world.settings, grant_type=TOKEN_EXCHANGE_GRANT)
    body.update(
        {
            "subject_token": subject,
            "subject_token_type": ACCESS_TOKEN_TYPE,
            "resource": resource,
            "delegation_assertion": proof,
        }
    )
    return world.http.post("/token", data=body, headers={} if dpop is None else {"DPoP": dpop})


def test_an_exchanged_token_is_bound_to_the_key_of_the_party_it_is_issued_to() -> None:
    """Not to the key of the token it came from: the frontend cannot use the
    agent's key, and does not need to."""
    world = World()
    root = _request(world, "agent", _proof(world)).json()["access_token"]
    hop = world.sign("agent", to="frontend", token=root)

    response = _exchange(world, "frontend", root, hop, R2, _proof(world, "frontend"))

    assert response.status_code == 200, response.text
    assert response.json()["token_type"] == "DPoP"
    claims = claims_of(response.json()["access_token"])
    assert claims["cnf"] == {"jkt": world.parties["frontend"].dpop_jkt}
    assert claims["cnf"]["jkt"] != world.parties["agent"].dpop_jkt


def test_a_token_bound_to_a_key_cannot_be_exchanged_for_a_bearer_token() -> None:
    """Otherwise the first hop is where the constraint ends: everything
    delegated from a bound token would be usable by whoever copied it."""
    world = World()
    root = _request(world, "agent", _proof(world)).json()["access_token"]
    hop = world.sign("agent", to="frontend", token=root)

    _refused(_exchange(world, "frontend", root, hop, R2))
    # The refusal did not spend the delegator's assertion.
    assert _exchange(world, "frontend", root, hop, R2, _proof(world, "frontend")).status_code == 200


def test_a_bearer_token_can_become_a_bound_one_at_any_hop() -> None:
    world = World()
    root = _request(world, "agent").json()["access_token"]
    hop = world.sign("agent", to="frontend", token=root)

    response = _exchange(world, "frontend", root, hop, R2, _proof(world, "frontend"))

    assert response.json()["token_type"] == "DPoP"
    onward = response.json()["access_token"]
    # And from there it stays bound.
    _refused(
        _exchange(world, "backend", onward, world.sign("frontend", to="backend", token=onward), R3)
    )


def test_only_a_party_entitled_to_a_token_learns_that_it_is_bound() -> None:
    """A caller with no right to the token gets the answer for a token that
    does not exist, whether or not it sent a proof."""
    world = World()
    root = _request(world, "agent", _proof(world)).json()["access_token"]
    hop = world.sign("agent", to="other", token=root)

    # `other` does not serve the audience this token is addressed to.
    refused = _exchange(world, "other", root, hop, R2)

    assert refused.status_code == 400
    assert refused.json()["error"] == "invalid_request"


def test_the_audit_log_says_which_check_refused_a_proof(caplog) -> None:
    world = World(frontend={"dpop_bound_access_tokens": True})
    good = _proof(world)

    with caplog.at_level(logging.INFO, logger="sts.audit"):
        _request(world, "agent", _proof(world, claims={"htm": "GET"}))
        _request(world, "agent", _proof(world, claims={"htu": "http://attacker.example/token"}))
        _request(world, "agent", good)
        _request(world, "agent", good)
        _request(world, "frontend")

    assert _reasons(caplog) == [
        "dpop_htm_mismatch",
        "dpop_htu_mismatch",
        "dpop_replayed",
        "dpop_proof_required",
    ]


def test_the_audit_log_records_what_a_token_was_bound_to(caplog) -> None:
    world = World()

    with caplog.at_level(logging.INFO, logger="sts.audit"):
        _request(world, "agent", _proof(world))
        _request(world, "agent")

    issued = [r.getMessage() for r in caplog.records if "token_issued" in r.getMessage()]
    assert issued[0].endswith(f"bound={world.parties['agent'].dpop_jkt}")
    assert issued[1].endswith("bound=-")


# --- the evidence, and the verifier ----------------------------------------------------


def _bound_chain(world: World) -> tuple[dict[str, Any], dict[str, Any], tuple[str, str, str]]:
    """agent -> frontend -> backend, every token bound to its holder's key."""
    from sts.evidence import build_bundle, trusted_keys_from_registry

    t1 = _request(world, "agent", _proof(world)).json()["access_token"]
    t2 = _exchange(
        world,
        "frontend",
        t1,
        world.sign("agent", to="frontend", token=t1),
        R2,
        _proof(world, "frontend"),
    ).json()["access_token"]
    t3 = _exchange(
        world,
        "backend",
        t2,
        world.sign("frontend", to="backend", token=t2),
        R3,
        _proof(world, "backend"),
    ).json()["access_token"]
    bundle = build_bundle(
        claims_of(t3)["jti"],
        store=world.tokens,
        registry=world.registry,
        settings=world.settings,
    )
    return bundle, trusted_keys_from_registry(world.registry), (t1, t2, t3)


def _verify(world: World, bundle: dict[str, Any], keys: dict[str, Any], tokens=None):
    from verifier.verify_chain import INTERNAL_ERROR, verify_bundle

    result = verify_bundle(
        bundle,
        trusted_keys=keys,
        expected_issuer=world.settings.issuer,
        tokens=list(tokens) if tokens else None,
        server_keys=world.http.get("/jwks.json").json() if tokens else None,
    )
    assert not [f for f in result.failures if f.startswith(INTERNAL_ERROR)], result.failures
    return result


def test_the_evidence_records_what_each_token_was_bound_to() -> None:
    world = World()
    bundle, keys, tokens = _bound_chain(world)

    assert [hop["cnf_jkt"] for hop in bundle["hops"]] == [
        world.parties[name].dpop_jkt for name in ("backend", "frontend", "agent")
    ]

    result = _verify(world, bundle, keys, tokens)
    assert result.ok, result.failures
    assert result.bound is True
    assert [hop["cnf_jkt"] for hop in result.hops] == [
        world.parties[name].dpop_jkt for name in ("agent", "frontend", "backend")
    ]


def test_a_chain_of_bearer_tokens_still_verifies_and_says_nothing_of_keys() -> None:
    world = World()
    t1 = _request(world, "agent").json()["access_token"]
    t2 = _exchange(world, "frontend", t1, world.sign("agent", to="frontend", token=t1), R2).json()[
        "access_token"
    ]
    from sts.evidence import build_bundle, trusted_keys_from_registry

    bundle = build_bundle(
        claims_of(t2)["jti"],
        store=world.tokens,
        registry=world.registry,
        settings=world.settings,
    )

    result = _verify(world, bundle, trusted_keys_from_registry(world.registry), (t1, t2))

    assert result.ok, result.failures
    assert all(hop["cnf_jkt"] is None for hop in result.hops)


def test_a_bundle_written_before_bindings_were_recorded_still_verifies() -> None:
    """An older bundle has no `cnf_jkt` member at all, and its tokens no `cnf`."""
    world = World()
    t1 = _request(world, "agent").json()["access_token"]
    t2 = _exchange(world, "frontend", t1, world.sign("agent", to="frontend", token=t1), R2).json()[
        "access_token"
    ]
    from sts.evidence import build_bundle, trusted_keys_from_registry

    bundle = build_bundle(
        claims_of(t2)["jti"],
        store=world.tokens,
        registry=world.registry,
        settings=world.settings,
    )
    for hop in bundle["hops"]:
        del hop["cnf_jkt"]

    assert _verify(world, bundle, trusted_keys_from_registry(world.registry), (t1, t2)).ok


def test_the_key_a_record_names_is_the_servers_word_until_the_token_is_supplied() -> None:
    """No delegator signs which key a token is bound to. The service does, in
    the token. The boundary, pinned on both sides."""
    import copy

    world = World()
    bundle, keys, tokens = _bound_chain(world)
    rewritten = copy.deepcopy(bundle)
    rewritten["hops"][0]["cnf_jkt"] = RegisteredClient(client_id="thief").dpop_jkt

    assert _verify(world, rewritten, keys).ok is True

    result = _verify(world, rewritten, keys, tokens)
    assert result.ok is False
    assert "cnf_jkt differ" in result.failures[0]


def test_a_bound_chain_cannot_be_passed_off_as_a_chain_of_bearer_tokens() -> None:
    """Strip every binding from the bundle. On its own it then describes a
    chain of bearer tokens, consistently. Against the signed token it does not."""
    import copy

    world = World()
    bundle, keys, tokens = _bound_chain(world)
    stripped = copy.deepcopy(bundle)
    for hop in stripped["hops"]:
        hop["cnf_jkt"] = None

    assert _verify(world, stripped, keys).ok is True

    result = _verify(world, stripped, keys, tokens[2:])
    assert result.ok is False
    assert "cnf_jkt differ" in result.failures[0]


def test_the_verifier_refuses_a_chain_in_which_a_binding_is_dropped() -> None:
    """The server never exchanges a bound token for a bearer one, so a bundle
    that says it did is not something the server produced."""
    import copy

    world = World()
    bundle, keys, _ = _bound_chain(world)
    dropped = copy.deepcopy(bundle)
    dropped["hops"][0]["cnf_jkt"] = None

    result = _verify(world, dropped, keys)

    assert result.ok is False
    assert "bound to none" in result.failures[0]
    assert result.hops[-1]["error"] == "binding dropped"


@pytest.mark.parametrize("value", [7, ["a"], {"jkt": "x"}, True, "   "])
def test_a_binding_in_a_record_that_is_not_a_thumbprint_is_refused(value) -> None:
    import copy

    world = World()
    bundle, keys, _ = _bound_chain(world)
    odd = copy.deepcopy(bundle)
    odd["hops"][1]["cnf_jkt"] = value

    result = _verify(world, odd, keys)

    assert result.ok is False
    assert "key binding that is not a thumbprint" in result.failures[0]


@pytest.mark.parametrize(
    "cnf", [{}, {"jkt": 7}, {"jkt": ""}, "a string", ["jkt"], {"x5t#S256": "abc"}]
)
def test_a_token_with_a_binding_the_verifier_cannot_read_matches_no_record(cnf) -> None:
    """Signed by the service's own key, so that only the comparison can refuse
    it: an unreadable `cnf` is a mismatch, never a bearer token."""
    world = World()
    t1 = _request(world, "agent").json()["access_token"]
    t2 = _exchange(world, "frontend", t1, world.sign("agent", to="frontend", token=t1), R2).json()[
        "access_token"
    ]
    from sts.evidence import build_bundle, trusted_keys_from_registry

    bundle = build_bundle(
        claims_of(t2)["jti"],
        store=world.tokens,
        registry=world.registry,
        settings=world.settings,
    )
    signing = world.keystore.signing_material()
    odd = jwt.encode(
        {"alg": signing.alg, "kid": signing.kid, "typ": "at+jwt"},
        claims_of(t2) | {"cnf": cnf},
        signing.private_key,
    )

    result = _verify(world, bundle, trusted_keys_from_registry(world.registry), (odd,))

    assert result.ok is False
    assert "cnf_jkt differ" in result.failures[0]


def test_the_verifiers_report_shows_which_key_each_token_was_bound_to() -> None:
    from verifier.verify_chain import _render

    world = World()
    bundle, keys, tokens = _bound_chain(world)

    text = _render(_verify(world, bundle, keys, tokens), bundle)

    for name in ("agent", "frontend", "backend"):
        assert f"bound: to the key {world.parties[name].dpop_jkt} (DPoP)" in text


# --- what the adversarial review of this phase found ---------------------------------


def _padded(value: str, zeros: int) -> str:
    raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    return base64.urlsafe_b64encode(b"\x00" * zeros + raw).rstrip(b"=").decode()


def _weak_rsa_proof(world: World, bits: int, pad_to_bytes: int | None) -> str:
    """A proof signed by an RSA key of ``bits``, whose modulus is written with
    leading zero bytes so that it *encodes* to ``pad_to_bytes``."""
    import warnings

    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        private = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    numbers = private.public_key().public_numbers()

    def b64(raw: bytes) -> str:
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

    size = bits // 8
    modulus = numbers.n.to_bytes(size, "big")
    if pad_to_bytes:
        modulus = b"\x00" * (pad_to_bytes - size) + modulus
    jwk = {"kty": "RSA", "n": b64(modulus), "e": b64(numbers.e.to_bytes(3, "big"))}
    header = b64(json.dumps({"typ": "dpop+jwt", "alg": "RS256", "jwk": jwk}).encode())
    payload = b64(
        json.dumps(
            {
                "jti": str(uuid.uuid4()),
                "htm": "POST",
                "htu": world.settings.token_endpoint,
                "iat": int(datetime.now(UTC).timestamp()),
            }
        ).encode()
    )
    signature = private.sign(f"{header}.{payload}".encode(), padding.PKCS1v15(), hashes.SHA256())
    return f"{header}.{payload}.{b64(signature)}"


def test_a_small_rsa_key_is_not_made_large_by_writing_zeros_in_front_of_it() -> None:
    """The size check measured the encoding and not the number. A modulus
    padded with zero bytes to 256 measured 2048 bits, verified, and the token
    was bound to it. A reviewer did this with a 512-bit key, which can be
    factored from the public half every proof carries."""
    world = World()

    _refused(_request(world, "agent", _weak_rsa_proof(world, 1024, pad_to_bytes=256)))
    _refused(_request(world, "agent", _weak_rsa_proof(world, 1024, pad_to_bytes=None)))


@pytest.mark.parametrize(
    ("modulus", "reason"),
    [
        (b"\x00" * 192 + b"\xc5" + b"\x01" * 63, "dpop_jwk_not_canonical"),
        (b"\x00" + b"\xc5" + b"\x01" * 255, "dpop_jwk_not_canonical"),
        (b"\xc5" + b"\x01" * 63, "dpop_jwk_too_small"),
        (b"\xc5" + b"\x01" * 127, "dpop_jwk_too_small"),
        # 256 bytes whose first is 0x01: 2041 bits, in an encoding 2048 long.
        (b"\x01" + b"\xff" * 255, "dpop_jwk_too_small"),
    ],
    ids=[
        "512 bits padded to 2048",
        "2048 bits with one zero byte in front",
        "512 bits",
        "1024 bits",
        "2041 bits written in 256 bytes",
    ],
)
def test_the_size_of_an_rsa_key_is_the_size_of_the_number(modulus, reason) -> None:
    """Checked where it is decided, on the JSON, with no signature involved:
    the sizes a library will not generate are the ones that matter most."""

    def b64(raw: bytes) -> str:
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

    with pytest.raises(UnusableKey) as refused:
        read_public_key({"kty": "RSA", "n": b64(modulus), "e": "AQAB"}, alg="RS256")

    assert f"dpop_jwk_{refused.value.code}" == reason


@pytest.mark.parametrize("member", ["x", "y"])
def test_a_key_has_one_way_of_being_written_and_so_one_thumbprint(member) -> None:
    """The thumbprint is a hash of the key's numbers *as written*. With a
    coordinate carrying a leading zero byte the same key verified and gave a
    different thumbprint, so one key could be bound under many names."""
    world = World()
    jwk = world.parties["agent"].dpop_key.as_dict(private=False)
    longer = jwk | {member: _padded(jwk[member], 1)}

    _refused(_request(world, "agent", _proof(world, header={"jwk": longer})))


def test_an_rsa_key_written_with_a_padded_exponent_or_modulus_is_refused() -> None:
    world = World()
    world.parties["agent"].dpop_key = RSAKey.generate_key(2048)
    jwk = world.parties["agent"].dpop_key.as_dict(private=False)

    for member in ("n", "e"):
        padded = jwk | {member: _padded(jwk[member], 1)}
        _refused(_request(world, "agent", _proof(world, header={"alg": "RS256", "jwk": padded})))
    # The control: the same key, written the one way it may be.
    assert _request(world, "agent", _proof(world, header={"alg": "RS256"})).status_code == 200


def test_a_key_number_that_is_not_canonical_base64url_is_refused() -> None:
    """32 bytes are 43 base64url characters, and the last carries two bits
    that belong to no byte. Set one, and a lenient decoder returns the same 32
    bytes: the same key under a string that hashes to a different thumbprint.
    The JOSE library in use happens to refuse such a string when it imports
    the key. This server refuses it first, so that a key having one thumbprint
    does not rest on that."""
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    world = World()
    jwk = world.parties["agent"].dpop_key.as_dict(private=False)
    last = alphabet.index(jwk["x"][-1])
    assert last % 4 == 0, "a canonical encoding leaves the spare bits clear"
    spare_bit_set = jwk["x"][:-1] + alphabet[last + 1]
    same_bytes = base64.urlsafe_b64decode(spare_bit_set + "=") == base64.urlsafe_b64decode(
        jwk["x"] + "="
    )
    assert same_bytes, "the control: it is the same number, written another way"

    _refused(_request(world, "agent", _proof(world, header={"jwk": jwk | {"x": spare_bit_set}})))
    _refused(_request(world, "agent", _proof(world, header={"jwk": jwk | {"x": jwk["x"] + "="}})))


@pytest.mark.parametrize(
    "htu",
    [
        " http://localhost:8000/token",
        "http://localhost:8000/token\n",
        "http://local\thost:8000/token",
        "ht\ntp://localhost:8000/to\rken",
        "\x00http://localhost:8000/token",
        "http://localhost:8000/token\x7f",
    ],
)
def test_an_address_with_a_space_or_a_control_character_in_it_is_not_this_address(htu) -> None:
    """The URL parser drops these without saying so, and what was compared
    was then not what had been signed."""
    world = World()

    _refused(_request(world, "agent", _proof(world, claims={"htu": htu})))


@pytest.mark.parametrize("htu", ["http://localhost:8000/%74oken", "http://localhost:8000/./token"])
def test_the_path_is_compared_as_written(htu) -> None:
    """Not the whole of the normalisation the RFC says a server SHOULD apply,
    and said to be less. A client that sends the address the metadata gave it
    is never affected."""
    world = World()

    _refused(_request(world, "agent", _proof(world, claims={"htu": htu})))


def test_a_proof_stops_being_accepted_at_the_instant_it_stops_being_remembered() -> None:
    """One tick apart, a proof could be used twice at the last instant of its
    window: still accepted, already forgotten."""
    settings = Settings(issuer="http://localhost:8000")
    client = RegisteredClient(client_id="agent")
    cache = JtiCache()
    made = datetime.now(UTC).replace(microsecond=0)
    raw = client.dpop_proof(settings, now=made)
    last = made + timedelta(
        seconds=settings.dpop_proof_max_age_seconds + settings.clock_skew_seconds
    )

    def use(at: datetime) -> None:
        proof = verify_dpop_proof(
            header_values=[raw],
            method="POST",
            endpoint=settings.token_endpoint,
            settings=settings,
            now=at,
        )
        assert proof is not None
        consume_dpop_proof(proof, client_id="agent", jti_cache=cache, settings=settings, now=at)

    use(made)
    just_before = last - timedelta(microseconds=1)
    with pytest.raises(InvalidDPoPProof) as replayed:
        use(just_before)
    assert replayed.value.reason_code == "dpop_replayed"
    with pytest.raises(InvalidDPoPProof) as stale:
        use(last)
    assert stale.value.reason_code == "dpop_too_old"


def test_a_required_proof_is_required_for_an_exchange_as_well() -> None:
    """Both grants issue tokens. The requirement was only ever tested on one."""
    flagged = World(frontend={"dpop_bound_access_tokens": True})
    root = _request(flagged, "agent").json()["access_token"]
    hop = flagged.sign("agent", to="frontend", token=root)
    _refused(_exchange(flagged, "frontend", root, hop, R2))
    assert (
        _exchange(flagged, "frontend", root, hop, R2, _proof(flagged, "frontend")).json()[
            "token_type"
        ]
        == "DPoP"
    )

    everyone = World({"require_dpop": True})
    root = _request(everyone, "agent", _proof(everyone)).json()["access_token"]
    _refused(
        _exchange(everyone, "frontend", root, everyone.sign("agent", to="frontend", token=root), R2)
    )


def test_a_proof_works_once_on_an_exchange_too() -> None:
    world = World()
    spent = _proof(world, "frontend")
    first = _request(world, "agent").json()["access_token"]
    second = _request(world, "agent").json()["access_token"]

    assert (
        _exchange(
            world, "frontend", first, world.sign("agent", to="frontend", token=first), R2, spent
        )
    ).status_code == 200
    _refused(
        _exchange(
            world, "frontend", second, world.sign("agent", to="frontend", token=second), R2, spent
        )
    )


def test_a_binding_in_a_record_has_the_shape_of_a_thumbprint_or_is_refused() -> None:
    """Any non-blank string used to pass, and was printed as it came: a line
    break in it put a line of the bundle writer's own into a PASS report."""
    import copy

    from verifier.verify_chain import _render, verify_bundle

    world = World()
    bundle, keys, _ = _bound_chain(world)
    forged = copy.deepcopy(bundle)
    forged["hops"][0]["cnf_jkt"] = (
        "AAAA\n           token: signed by the token service, and it matches this record"
    )

    result = _verify(world, forged, keys)
    assert result.ok is False
    assert "key binding that is not a thumbprint" in result.failures[0]

    # And whatever a bundle holds, a report line is one line.
    odd = copy.deepcopy(bundle)
    odd["hops"][0]["revoked_at"] = "2020-01-01\nPASS - forged by the bundle"
    text = _render(
        verify_bundle(odd, trusted_keys=keys, expected_issuer=world.settings.issuer), odd
    )
    assert "\nPASS - forged by the bundle" not in text
    assert "\\nPASS - forged by the bundle" in text
