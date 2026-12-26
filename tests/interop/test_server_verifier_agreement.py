"""If the server issues a token, the verifier passes the evidence for it.

The two programs apply the same rules with different code and different JOSE
libraries. That is what makes a PASS worth something, and it is also how they
came to disagree: an outside audit found four assertions and one client key that
the server accepted and the verifier refused. Each was a token issued for a
delegation nobody could ever show to be genuine. ``docs/reviews/0009-outside-audit.md``
has the account.

Every deviation below was tried on its own by hand first. Here each is tried on
its own again, with the answer written down, and then in combination, where the
only thing asserted is the sentence at the top of this file.
"""

from __future__ import annotations

import base64
import time
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from sts.clients import ClientRegistry, ClientRegistryError
from verifier.verify_chain import (
    clients_in_registry,
    depth_limits_from_registry,
    keys_from_registry,
    scope_limits_from_registry,
    verify_bundle,
)

from ..chains import claims_of  # noqa: TID252
from ..conftest import OMIT, RegisteredClient, sign_by_hand  # noqa: TID252
from ..negative.test_entitlements import R1, R2, R3, World  # noqa: TID252

pytestmark = pytest.mark.interop

#: name -> (header members, claims, grant members, whether the server issues).
#: A claim that is a function is given the current second.
DEVIATIONS: dict[str, tuple[dict[str, Any], dict[str, Any], dict[str, Any], bool]] = {
    # --- the JOSE header (RFC 7515 s4)
    "an unknown header member": ({"trust_chain": ["x"]}, {}, {}, True),
    "a header member that belongs in the claims": ({"iat": 1}, {}, {}, True),
    "a typ with the media type prefix": ({"typ": "application/dlg+jwt"}, {}, {}, True),
    "a typ in capitals": ({"typ": "DLG+JWT"}, {}, {}, True),
    "the typ of an access token": ({"typ": "at+jwt"}, {}, {}, False),
    "a typ of another tree": ({"typ": "text/dlg+jwt"}, {}, {}, False),
    "a typ with the prefix twice": (
        {"typ": "application/application/dlg+jwt"},
        {},
        {},
        False,
    ),
    "an empty crit": ({"crit": []}, {}, {}, False),
    "a crit naming kid": ({"crit": ["kid"]}, {}, {}, False),
    "a crit naming typ": ({"crit": ["typ"]}, {}, {}, False),
    "a crit naming alg": ({"crit": ["alg"]}, {}, {}, False),
    "a crit naming an extension": ({"crit": ["exp"], "exp": 1}, {}, {}, False),
    "b64 true and critical": ({"crit": ["b64"], "b64": True}, {}, {}, False),
    # --- times
    "ends before it begins": (
        {},
        {"iat": lambda now: now + 20, "exp": lambda now: now - 20},
        {},
        False,
    ),
    "ends as it begins": ({}, {"iat": lambda now: now, "exp": lambda now: now}, {}, False),
    "a second long": ({}, {"iat": lambda now: now, "exp": lambda now: now + 1}, {}, True),
    "times with a fraction": (
        {},
        {"iat": lambda now: now - 0.5, "exp": lambda now: now + 60.5},
        {},
        True,
    ),
    "issued a little ahead": (
        {},
        {"iat": lambda now: now + 30, "exp": lambda now: now + 90},
        {},
        True,
    ),
    "expired a little ago": (
        {},
        {"iat": lambda now: now - 90, "exp": lambda now: now - 30},
        {},
        True,
    ),
    "as long as is allowed": (
        {},
        {"iat": lambda now: now, "exp": lambda now: now + 300},
        {},
        True,
    ),
    "longer than is allowed by less than the server can see": (
        {},
        {"iat": lambda now: float(now), "exp": lambda now: now + 300.0000002},
        {},
        True,
    ),
    "an nbf of the epoch": ({}, {"nbf": 0}, {}, True),
    "longer than is allowed": (
        {},
        {"iat": lambda now: now - 10, "exp": lambda now: now + 291},
        {},
        False,
    ),
    "a past nbf": ({}, {"nbf": lambda now: now - 5}, {}, True),
    "a null nbf": ({}, {"nbf": None}, {}, False),
    "no iat": ({}, {"iat": OMIT}, {}, False),
    # --- the other claims
    "an audience in a list": ({}, {"aud": ["http://localhost:8000"]}, {}, True),
    "a second audience": ({}, {"aud": ["http://localhost:8000", "https://b.example"]}, {}, False),
    "an unknown claim": ({}, {"extra": {"a": [1]}}, {}, True),
    # --- the grant
    "an unknown grant member": ({}, {}, {"resources": [R2]}, False),
    "a null token_jti": ({}, {}, {"token_jti": None}, False),
    "a null resource": ({}, {}, {"resource": None}, False),
    "the wrong token_jti": ({}, {}, {"token_jti": "another"}, False),
    "a resource as text": ({}, {}, {"resource": R2}, True),
    "a resource named twice": ({}, {}, {"resource": [R2, R2]}, True),
    "a resource elsewhere": ({}, {}, {"resource": [R1]}, False),
    "a null parent_hash": ({}, {}, {"parent_hash": None}, True),
    "an empty parent_hash": ({}, {}, {"parent_hash": ""}, True),
    "two spaces between scopes": ({}, {}, {"scope": "read  write"}, True),
    "a tab between scopes": ({}, {}, {"scope": "read\twrite"}, False),
    "a no-break space between scopes": ({}, {}, {"scope": "read\u00a0write"}, False),
    "a scope nobody has as well": ({}, {}, {"scope": "read admin"}, True),
    "no scope": ({}, {}, {"scope": ""}, False),
    "a depth of zero": ({}, {}, {"max_depth": 0}, False),
    "a depth of true": ({}, {}, {"max_depth": True}, False),
    "a very large depth": ({}, {}, {"max_depth": 10**30}, True),
}

WORLD = World()


def _hop(world: World, root: str, names: tuple[str, ...]) -> str:
    """An assertion from the agent to the frontend with these deviations."""
    agent, claims = world.parties["agent"], claims_of(root)
    now = int(time.time())
    header: dict[str, Any] = {"alg": agent.alg, "kid": agent.kid, "typ": "dlg+jwt"}
    grant: dict[str, Any] = {"to": "frontend", "scope": "read", "max_depth": 5}
    payload: dict[str, Any] = {
        "iss": "agent",
        "sub": claims["sub"],
        "aud": world.settings.issuer,
        "jti": f"{time.time_ns()}",
        "iat": now,
        "exp": now + 120,
    }
    for name in names:
        heads, body, limits, _ = DEVIATIONS[name]
        header |= heads
        payload |= {k: v(now) if callable(v) else v for k, v in body.items()}
        grant |= limits
    payload["dlg"] = grant
    payload = {name: value for name, value in payload.items() if value is not OMIT}
    return sign_by_hand(header, payload, agent.private_key)


def _registry_document(world: World) -> dict[str, Any]:
    return {
        "clients": {
            name: party.registry_entry(allowed_scopes=["read", "write"], **World.DEFAULTS[name])
            for name, party in world.parties.items()
        }
    }


def _audit(world: World, holder: str, token: str, registry: dict[str, Any]):
    """What an auditor does with the registry, the newest token and the keys."""
    bundle = world.evidence(holder, token)
    assert bundle.status_code == 200, bundle.text
    return verify_bundle(
        bundle.json(),
        trusted_keys=keys_from_registry(registry),
        expected_issuer=world.settings.issuer,
        tokens=[token],
        server_keys=world.http.get("/jwks.json").json(),
        require_bound=True,
        scope_limits=scope_limits_from_registry(registry),
        depth_limits=depth_limits_from_registry(registry),
        registered=clients_in_registry(registry),
    )


def _try(names: tuple[str, ...]) -> bool:
    """Whether the server issued; if it did, the verifier has agreed."""
    root = WORLD.token("agent")
    response = WORLD.exchange("frontend", root, _hop(WORLD, root, names), R2)
    if response.status_code != 200:
        assert response.status_code == 400, response.text
        return False
    token = response.json()["access_token"]

    # The next hop too: what this one established is what that one is held to.
    second = WORLD.exchange("backend", token, WORLD.sign("frontend", to="backend", token=token), R3)
    holder, newest = "frontend", token
    if second.status_code == 200:
        holder, newest = "backend", second.json()["access_token"]

    verdict = _audit(WORLD, holder, newest, _registry_document(WORLD))
    assert verdict.ok, (names, verdict.failures)
    assert verdict.bound
    return True


@pytest.mark.parametrize("name", DEVIATIONS)
def test_one_deviation_at_a_time(name) -> None:
    assert _try((name,)) is DEVIATIONS[name][3]


@settings(
    max_examples=120,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large],
)
@given(st.lists(st.sampled_from([n for n, d in DEVIATIONS.items() if d[3]]), max_size=5))
def test_whatever_the_server_issues_the_verifier_passes(names) -> None:
    """Combinations of deviations the server lets through one at a time."""
    _try(tuple(names))


def _with_zero_in_front(value: str) -> str:
    raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    return base64.urlsafe_b64encode(b"\x00" + raw).rstrip(b"=").decode()


#: name -> (change to the registered key, whether the registry loads)
KEYS: dict[str, tuple[Any, bool]] = {
    "as generated": (lambda jwk: jwk, True),
    "without use or alg": (
        lambda jwk: {k: v for k, v in jwk.items() if k not in ("use", "alg")},
        True,
    ),
    "with key_ops verify": (lambda jwk: jwk | {"key_ops": ["verify"]}, True),
    "with an unknown member": (lambda jwk: jwk | {"note": "the 2026 key"}, True),
    "with a long kid": (lambda jwk: jwk | {"kid": "k" * 256}, True),
    "with a zero in front of x": (lambda jwk: jwk | {"x": _with_zero_in_front(jwk["x"])}, False),
    "with a zero in front of y": (lambda jwk: jwk | {"y": _with_zero_in_front(jwk["y"])}, False),
    "with base64 padding": (lambda jwk: jwk | {"x": jwk["x"] + "="}, False),
}


@pytest.mark.parametrize("name", KEYS)
def test_a_key_the_server_loads_is_one_the_verifier_can_use(name) -> None:
    change, loads = KEYS[name]
    world = World.__new__(World)
    template = World()
    world.parties, world.keystore, world.tokens = (
        template.parties,
        template.keystore,
        template.tokens,
    )
    agent = world.parties["agent"]
    jwk = change(agent.public_jwk)
    entry = {"agent": {"jwks": [jwk]}}
    if not loads:
        with pytest.raises(ClientRegistryError):
            world._open(None, entry)
        return
    world._open(None, entry)

    signed_as = {"header": {"kid": jwk["kid"]}}
    body = agent.form(world.settings, **signed_as) | {"resource": R1}
    root = world.http.post("/token", data=body).json()["access_token"]
    proof = world.sign("agent", to="frontend", token=root, **signed_as)
    response = world.exchange("frontend", root, proof, R2)
    assert response.status_code == 200, response.text

    document = _registry_document(world)
    document["clients"]["agent"]["jwks"] = [jwk]
    ClientRegistry.from_mapping(document)
    verdict = _audit(world, "frontend", response.json()["access_token"], document)
    assert verdict.ok, verdict.failures


def test_a_clock_that_was_set_back_does_not_spoil_the_evidence(monkeypatch) -> None:
    """The root was issued by a clock two seconds fast, which is then corrected:
    the hop was recorded as older than the token it came from."""
    root = WORLD.token("agent")
    hop = WORLD.sign("agent", to="frontend", token=root)

    class SetBack(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime.now(tz) - timedelta(seconds=2)

    monkeypatch.setattr("sts.app.datetime", SetBack)
    response = WORLD.exchange("frontend", root, hop, R2)
    monkeypatch.undo()

    assert response.status_code == 200, response.text
    verdict = _audit(WORLD, "frontend", response.json()["access_token"], _registry_document(WORLD))
    assert verdict.ok, verdict.failures


def test_a_clock_set_far_back_does_not_get_a_hop_nobody_can_verify(monkeypatch) -> None:
    """The delegator signs by the corrected clock, and the token is still dated by
    the fast one: at the moment the hop would be recorded, the assertion is over.
    Judged by the corrected clock alone it was issued, and failed every audit."""
    behind = timedelta(seconds=200)
    assert behind > timedelta(seconds=WORLD.settings.clock_skew_seconds + 60)
    root = WORLD.token("agent")
    corrected = datetime.now(UTC) - behind
    hop = WORLD.sign("agent", to="frontend", token=root, now=corrected, lifetime_seconds=60)

    class SetBack(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime.now(tz) - behind

    monkeypatch.setattr("sts.app.datetime", SetBack)
    response = WORLD.exchange("frontend", root, hop, R2)
    monkeypatch.undo()

    assert response.status_code == 400, response.text


@pytest.mark.parametrize("alg", ["ES256", "RS256"])
def test_every_algorithm_the_server_takes_from_a_client_can_be_audited(alg) -> None:
    template = World()
    template.parties["agent"] = RegisteredClient(client_id="agent", alg=alg)
    template._open(None, {})
    root = template.token("agent")
    response = template.exchange(
        "frontend", root, template.sign("agent", to="frontend", token=root), R2
    )
    assert response.status_code == 200, response.text

    document = _registry_document(template)
    assert _audit(template, "frontend", response.json()["access_token"], document).ok
