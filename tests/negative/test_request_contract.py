"""What the RFCs say a request may look like, and what the answer is when it does not.

An outside audit read the server against the documents it cites. These are the
places it was right: an answer with the wrong code, a request accepted that the
RFC says to refuse, and one refused that the RFC says to accept.
``docs/reviews/0009-outside-audit.md`` lists them, and the ones left as they are.
"""

from __future__ import annotations

import re
import time
from typing import Any

import pytest

from sts.clientauth import CLIENT_ASSERTION_TYPE
from sts.metadata import ACCESS_TOKEN_TYPE

from ..chains import claims_of  # noqa: TID252
from ..conftest import RESOURCE, sign_by_hand, with_header  # noqa: TID252
from .test_entitlements import R2, World

pytestmark = pytest.mark.negative

WORLD = World()
AGENT = WORLD.parties["agent"]


def _form(**changes: Any) -> dict[str, str]:
    form = AGENT.form(WORLD.settings) | {"resource": RESOURCE} | changes
    return {name: value for name, value in form.items() if value is not None}


def _audit(caplog) -> list[str]:
    return [r.getMessage() for r in caplog.records if r.name == "sts.audit"]


def _refused(response, status: int, error: str, reason: str, caplog) -> str:
    assert (response.status_code, response.json()["error"]) == (status, error), response.text
    assert f" reason={reason} " in _audit(caplog)[-1], _audit(caplog)
    return response.json()["error_description"]


@pytest.fixture(autouse=True)
def _listen(caplog, monkeypatch):
    import logging

    monkeypatch.setattr(logging.getLogger("sts"), "propagate", True)
    caplog.set_level("INFO", logger="sts")


# --- how a client authenticates (RFC 6749 s2.3, s5.2) ------------------------------------


@pytest.mark.parametrize("path", ["/token", "/introspect", "/revoke", "/evidence"])
def test_authentication_by_header_gets_a_401_and_a_challenge(path, caplog) -> None:
    response = WORLD.http.post(path, data={"token": "x"}, headers={"Authorization": "Basic YTpi"})

    said = _refused(response, 401, "invalid_client", "authorization_header_unsupported", caplog)
    assert response.headers["www-authenticate"] == 'Basic realm="token service"'
    assert "private_key_jwt" in said


@pytest.mark.parametrize(
    ("sent", "challenge"),
    [("Bearer abc", "Bearer"), ("DPoP abc", "DPoP"), ("", "Basic"), ('a"b c', "Basic")],
)
def test_the_challenge_names_the_scheme_the_client_used(sent, challenge) -> None:
    response = WORLD.http.post("/token", data={}, headers={"Authorization": sent})
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == f'{challenge} realm="token service"'


def test_a_client_secret_is_named_as_what_was_wrong(caplog) -> None:
    form = _form(client_assertion=None, client_assertion_type=None, client_secret="s")
    said = _refused(
        WORLD.http.post("/token", data=form),
        400,
        "invalid_client",
        "client_secret_unsupported",
        caplog,
    )
    assert "client_secret" in said


@pytest.mark.parametrize(
    ("form", "headers"),
    [
        ({"client_secret": "s"}, {}),
        ({}, {"Authorization": "Basic YTpi"}),
        ({"client_secret": "s", "client_assertion": None}, {"Authorization": "Basic YTpi"}),
    ],
)
def test_two_ways_of_authenticating_are_one_too_many(form, headers, caplog) -> None:
    """Even when one of them is a genuine assertion: a secret sent beside it by
    mistake went on travelling, and nobody was told."""
    response = WORLD.http.post("/token", data=_form(**form), headers=headers)
    _refused(response, 400, "invalid_request", "client_auth_methods_multiple", caplog)


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        ({"client_assertion": None}, "assertion_missing"),
        ({"client_assertion_type": None}, "assertion_type_missing"),
        ({"client_assertion_type": "urn:other"}, "assertion_type_unsupported"),
        ({"client_assertion": "not a jwt"}, "assertion_malformed"),
        ({"client_assertion": "a.b.c"}, "assertion_malformed"),
    ],
)
def test_authentication_that_was_not_there_is_invalid_client(changes, reason, caplog) -> None:
    response = WORLD.http.post("/token", data=_form(**changes))
    _refused(response, 400, "invalid_client", reason, caplog)


# --- the client assertion ----------------------------------------------------------------


@pytest.mark.parametrize("header", [{"note": "x"}, {"typ": "application/JWT"}, {"b64": True}])
def test_a_header_member_nobody_marked_critical_is_ignored(header) -> None:
    signed = with_header(AGENT.assertion(WORLD.settings), AGENT.private_key, **header)
    assert WORLD.http.post("/token", data=_form(client_assertion=signed)).status_code == 200


@pytest.mark.parametrize(
    "header",
    [
        {"crit": []},
        {"crit": ["kid"]},
        {"crit": ["exp"], "exp": 1},
        {"crit": ["b64"], "b64": True},
    ],
)
def test_a_critical_header_is_refused_in_a_client_assertion(header, caplog) -> None:
    signed = with_header(AGENT.assertion(WORLD.settings), AGENT.private_key, **header)
    response = WORLD.http.post("/token", data=_form(client_assertion=signed))
    _refused(response, 400, "invalid_client", "assertion_crit_unsupported", caplog)


@pytest.mark.parametrize("lifetime", [0, -10])
def test_an_assertion_that_ends_before_it_begins_is_refused(lifetime, caplog) -> None:
    now = int(time.time())
    signed = AGENT.assertion(WORLD.settings, claims={"iat": now, "exp": now + lifetime})
    response = WORLD.http.post("/token", data=_form(client_assertion=signed))
    _refused(response, 400, "invalid_client", "assertion_exp_before_iat", caplog)


# --- the delegation assertion ---------------------------------------------------------------


def _exchange(header: dict[str, Any] | None = None, **grant: Any):
    root = WORLD.token("agent")
    now = int(time.time())
    claims = {
        "iss": "agent",
        "sub": "agent",
        "aud": WORLD.settings.issuer,
        "jti": f"{time.time_ns()}",
        "iat": now,
        "exp": now + 100,
        "dlg": {"to": "frontend", "scope": "read", "max_depth": 5} | grant,
    }
    head = {"alg": "ES256", "kid": AGENT.kid, "typ": "dlg+jwt"} | (header or {})
    return WORLD.exchange("frontend", root, sign_by_hand(head, claims, AGENT.private_key), R2)


@pytest.mark.parametrize("member", ["resources", "audience", "tokenjti", "expires"])
def test_a_limit_the_server_does_not_know_is_refused(member, caplog) -> None:
    """Ignoring it issued a token without the limit its delegator signed."""
    response = _exchange(**{member: "x"})
    _refused(response, 400, "invalid_request", "delegation_member_unknown", caplog)


@pytest.mark.parametrize("member", ["token_jti", "resource"])
def test_a_limit_written_as_null_is_not_no_limit(member, caplog) -> None:
    response = _exchange(**{member: None})
    assert response.status_code == 400
    assert "delegation_" in _audit(caplog)[-1]


@pytest.mark.parametrize("header", [{"crit": ["kid"]}, {"crit": []}])
def test_a_critical_header_is_refused_in_a_delegation_assertion(header, caplog) -> None:
    _refused(_exchange(header), 400, "invalid_request", "delegation_crit_unsupported", caplog)


# --- parameters -------------------------------------------------------------------------------


@pytest.mark.parametrize("sent", [None, ""])
def test_no_grant_type_is_a_missing_parameter_and_not_an_unknown_grant(sent, caplog) -> None:
    said = _refused(
        WORLD.http.post("/token", data=_form(grant_type=sent)),
        400,
        "invalid_request",
        "grant_type_missing",
        caplog,
    )
    assert "grant_type" in said


@pytest.mark.parametrize("scope", ["read\twrite", "léger", 'a"b'])
def test_a_scope_outside_the_syntax_is_invalid_scope(scope) -> None:
    response = WORLD.http.post("/token", data=_form(scope=scope))
    assert (response.status_code, response.json()["error"]) == (400, "invalid_scope")


@pytest.mark.parametrize(
    "form",
    [
        {"grant_type": 'say "é\\\n'},
        {"scope": "léger"},
        {"client_assertion_type": 'é"\\'},
    ],
)
def test_a_description_holds_only_the_characters_the_rfc_allows(form) -> None:
    said = WORLD.http.post("/token", data=_form(**form)).json()["error_description"]
    assert re.fullmatch(r"[\x20\x21\x23-\x5B\x5D-\x7E]+", said), said


@pytest.mark.parametrize(
    "header", [("Content-Type", "multipart/form-data; boundary=x"), ("Content-Length", "5")]
)
def test_a_header_that_says_what_the_body_is_may_be_said_once(header, caplog) -> None:
    """The guard read the last one and the framework the first."""
    body = "grant_type=client_credentials"
    response = WORLD.http.post(
        "/token",
        content=body,
        headers=[
            header,
            ("Content-Type", "application/x-www-form-urlencoded"),
            ("Content-Length", str(len(body))),
        ],
    )
    _refused(response, 400, "invalid_request", "header_repeated", caplog)


# --- what can be read without a token --------------------------------------------------------


@pytest.mark.parametrize(
    "path", ["/.well-known/oauth-authorization-server", "/jwks.json", "/healthz"]
)
def test_head_answers_as_get_does(path) -> None:
    got, headed = WORLD.http.get(path), WORLD.http.head(path)
    assert (headed.status_code, headed.content) == (200, b"")
    assert headed.headers["cache-control"] == got.headers["cache-control"]


# --- the audit log says what happened -----------------------------------------------------------


def test_reading_and_revoking_leave_a_line_each(caplog) -> None:
    token = WORLD.token("agent")
    jti = claims_of(token)["jti"]
    form = lambda t: AGENT.form(WORLD.settings) | {"token": t}  # noqa: E731
    caplog.clear()

    WORLD.http.post("/introspect", data=form(token))
    WORLD.http.post("/introspect", data=form("unknown"))
    WORLD.http.post("/revoke", data=form(token))
    WORLD.http.post("/revoke", data=form(token))
    WORLD.http.post("/revoke", data=form("unknown"))
    WORLD.http.post("/introspect", data=form(token))
    WORLD.http.get("/nothing-here")
    WORLD.http.get("/token")

    assert _audit(caplog) == [
        f"token_introspected caller=agent owner=agent jti={jti} active=yes",
        "introspection_unknown caller=agent",
        f"token_revoked client_id=agent jti={jti}",
        f"token_already_revoked client_id=agent jti={jti}",
        "revocation_unknown caller=agent",
        f"token_introspected caller=agent owner=agent jti={jti} active=no",
        "request_unroutable status=404 method='GET' path='/nothing-here'",
        "request_unroutable status=405 method='GET' path='/token'",
    ]


def test_the_identifiers_are_the_ones_the_rfcs_register() -> None:
    """Spelled out here, so that a change to a constant is seen."""
    assert CLIENT_ASSERTION_TYPE == "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
    assert ACCESS_TOKEN_TYPE == "urn:ietf:params:oauth:token-type:access_token"  # noqa: S105


# --- evidence survives what other clients do -------------------------------------------------


def test_the_client_that_began_a_chain_cannot_erase_it_by_asking_for_tokens() -> None:
    """Over HTTP, as the audit did it, with the quotas made small. The root
    expires; the agent goes on asking; the frontend's evidence stays whole."""
    world = World({"access_token_ttl_seconds": 1, "key_retirement_grace_seconds": 100})
    world.tokens._max, world.tokens._max_per_client = 100, 5  # noqa: SLF001
    root = world.token("agent")
    hop = world.exchange("frontend", root, world.sign("agent", to="frontend", token=root), R2)
    assert hop.status_code == 200, hop.text
    time.sleep(1.1)

    for _ in range(12):
        response = world.request("agent")
        if response.status_code == 503:
            time.sleep(1.05)

    bundle = world.evidence("frontend", hop.json()["access_token"])
    assert bundle.status_code == 200, bundle.text
    assert len(bundle.json()["hops"]) == 2


def test_the_client_that_ends_a_chain_cannot_erase_its_hop_by_asking_for_tokens(caplog) -> None:
    """The other end of the same chain, over HTTP. The resource the token is for
    can still export the evidence, and it still verifies."""
    caplog.set_level("INFO", logger="sts.audit")
    world = World({"access_token_ttl_seconds": 2, "key_retirement_grace_seconds": 100})
    world.tokens._max, world.tokens._max_per_client = 100, 5  # noqa: SLF001
    root = world.token("agent")
    hop = world.exchange("frontend", root, world.sign("agent", to="frontend", token=root), R2)
    assert hop.status_code == 200, hop.text
    time.sleep(2.1)

    asked = 0
    while asked < 12:
        if world.request("frontend").status_code == 200:
            asked += 1
        else:
            time.sleep(0.5)

    bundle = world.evidence("frontend", hop.json()["access_token"])
    assert bundle.status_code == 200, bundle.text
    assert len(bundle.json()["hops"]) == 2
    assert "evidence_discarded" not in caplog.text
