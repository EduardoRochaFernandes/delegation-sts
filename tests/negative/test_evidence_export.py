"""Evidence export from the running server.

The bundle is what an auditor takes away, so the endpoint that produces it is a
read path over every chain the server knows. These tests pin who may read which
chain, what the bundle must never contain, and that asking for one changes
nothing on the server.
"""

from __future__ import annotations

import base64
import json

import pytest
from fastapi.testclient import TestClient
from joserfc import jwt as jose
from joserfc.jwk import ECKey

from sts.app import create_app
from sts.clients import ClientRegistry
from sts.config import TOKEN_EXCHANGE_GRANT
from sts.evidence import trusted_keys_from_registry
from sts.metadata import ACCESS_TOKEN_TYPE
from sts.replay import JtiCache
from sts.tokens import TokenStore
from verifier.verify_chain import verify_bundle

from ..chains import claims_of  # noqa: TID252
from ..conftest import RESOURCE, SECOND_RESOURCE, THIRD_RESOURCE, RegisteredClient  # noqa: TID252
from .test_entitlements import World

pytestmark = pytest.mark.negative


def _claims(token: str) -> dict:
    payload = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


@pytest.fixture
def world(proving_settings):
    """A three-party chain on a server with an auditor and an unrelated client."""
    agent = RegisteredClient(client_id="agent")
    frontend = RegisteredClient(client_id="frontend")
    backend = RegisteredClient(client_id="backend")
    auditor = RegisteredClient(client_id="auditor")
    outsider = RegisteredClient(client_id="outsider")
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
                "auditor": auditor.registry_entry(allowed_scopes=["read"], may_introspect=True),
                "outsider": outsider.registry_entry(allowed_scopes=["read"]),
            }
        }
    )
    settings = proving_settings
    http = TestClient(
        create_app(
            settings=settings,
            registry=registry,
            jti_cache=JtiCache(),
            token_store=TokenStore(),
        )
    )

    def exchange(actor, subject_token, assertion, resource):
        body = actor.form(settings, grant_type=TOKEN_EXCHANGE_GRANT)
        body.update(
            {
                "subject_token": subject_token,
                "subject_token_type": ACCESS_TOKEN_TYPE,
                "resource": resource,
                "delegation_assertion": assertion,
            }
        )
        response = http.post("/token", data=body)
        assert response.status_code == 200, response.text
        return response.json()["access_token"]

    body = agent.form(settings, grant_type="client_credentials")
    body["resource"] = RESOURCE
    t1 = http.post("/token", data=body).json()["access_token"]
    t2 = exchange(
        frontend,
        t1,
        agent.delegation_assertion(settings, to="frontend", subject="agent", scope="read"),
        SECOND_RESOURCE,
    )
    t3 = exchange(
        backend,
        t2,
        frontend.delegation_assertion(
            settings,
            to="backend",
            subject="agent",
            scope="read",
            parent_hash=_claims(t2)["chain_hash"],
        ),
        THIRD_RESOURCE,
    )
    return {
        "http": http,
        "settings": settings,
        "registry": registry,
        "agent": agent,
        "frontend": frontend,
        "backend": backend,
        "auditor": auditor,
        "outsider": outsider,
        "tokens": (t1, t2, t3),
    }


def _export(w, caller, token):
    return w["http"].post("/evidence", data={**caller.form(w["settings"]), "token": token})


# --- what the endpoint gives the party entitled to it --------------------------


def test_the_holder_exports_a_bundle_that_verifies_offline(world) -> None:
    """The end-to-end claim: server export, then verification with outside keys."""
    response = _export(world, world["backend"], world["tokens"][2])

    assert response.status_code == 200, response.text
    assert response.headers["cache-control"] == "no-store"
    bundle = response.json()
    assert len(bundle["hops"]) == 3

    result = verify_bundle(
        bundle,
        trusted_keys=trusted_keys_from_registry(world["registry"]),
        expected_issuer=world["settings"].issuer,
    )
    assert result.ok, result.failures


def test_a_client_flagged_for_introspection_may_export_any_chain(world) -> None:
    response = _export(world, world["auditor"], world["tokens"][2])

    assert response.status_code == 200
    assert response.json()["subject_jti"] == _claims(world["tokens"][2])["jti"]


def test_a_mid_chain_holder_gets_the_chain_up_to_its_own_token(world) -> None:
    response = _export(world, world["frontend"], world["tokens"][1])

    assert response.status_code == 200
    assert len(response.json()["hops"]) == 2


def test_the_metadata_advertises_the_endpoint(world) -> None:
    metadata = world["http"].get("/.well-known/oauth-authorization-server").json()

    assert metadata["evidence_endpoint"] == world["settings"].evidence_endpoint
    assert world["http"].post("/evidence").status_code != 404


# --- what it must never give ---------------------------------------------------


def test_the_exported_bundle_contains_no_access_token(world) -> None:
    """A bundle is handed to auditors; a bearer token inside it would be a leak."""
    raw = _export(world, world["backend"], world["tokens"][2]).text

    for token in world["tokens"]:
        assert token not in raw
        assert token.split(".")[2] not in raw


def test_the_exported_bundle_contains_no_private_key_material(world) -> None:
    bundle = _export(world, world["backend"], world["tokens"][2]).json()

    for entry in bundle["client_keys"].values():
        for jwk in entry["keys"]:
            assert not {"d", "p", "q", "dp", "dq", "qi", "k"} & set(jwk)


def test_an_unrelated_client_cannot_export_someone_elses_chain(world) -> None:
    response = _export(world, world["outsider"], world["tokens"][2])

    assert response.status_code == 400
    assert "hops" not in response.json()


def test_an_earlier_holder_cannot_export_the_chain_beyond_its_own_token(world) -> None:
    """Being in the chain is not ownership of what was built on top of it."""
    response = _export(world, world["frontend"], world["tokens"][2])

    assert response.status_code == 400


def test_a_refusal_is_indistinguishable_from_an_unknown_token(world) -> None:
    """Otherwise the endpoint tells any client which tokens exist."""
    denied = _export(world, world["outsider"], world["tokens"][2])
    unknown = _export(world, world["outsider"], "not.a.token")

    assert denied.status_code == unknown.status_code == 400
    assert denied.json() == unknown.json()


def test_an_unauthenticated_caller_gets_nothing(world) -> None:
    response = world["http"].post("/evidence", data={"token": world["tokens"][2]})

    assert response.status_code == 400
    assert response.json()["error"] in {"invalid_request", "invalid_client"}
    assert "hops" not in response.json()


def test_a_token_this_server_did_not_sign_is_refused(world) -> None:
    """The jti is real, the signature is not: the lookup must not trust claims."""
    forged = jose.encode(
        {"alg": "ES256", "typ": "at+jwt", "kid": "forged"},
        _claims(world["tokens"][2]),
        ECKey.generate_key("P-256"),
    )

    assert _export(world, world["backend"], forged).status_code == 400


@pytest.mark.parametrize("token", ["", None])
def test_a_missing_token_is_refused(world, token) -> None:
    data = dict(world["backend"].form(world["settings"]))
    if token is not None:
        data["token"] = token

    assert world["http"].post("/evidence", data=data).status_code == 400


def test_get_is_not_allowed(world) -> None:
    """Tokens in a query string end up in logs."""
    assert world["http"].get("/evidence").status_code == 405


# --- asking for evidence changes nothing ---------------------------------------


def test_a_revoked_chain_can_still_be_exported_and_shows_the_revocation(world) -> None:
    """The audit that matters most is the one after something was revoked."""
    t1, _, t3 = world["tokens"]
    revoked = world["http"].post(
        "/revoke", data={**world["agent"].form(world["settings"]), "token": t1}
    )
    assert revoked.status_code == 200

    response = _export(world, world["auditor"], t3)

    assert response.status_code == 200
    root = response.json()["hops"][-1]
    assert root["jti"] == _claims(t1)["jti"]
    assert root["revoked_at"] is not None


def test_exporting_does_not_alter_what_the_server_holds(world) -> None:
    before = world["http"].get("/healthz").json()
    first = _export(world, world["backend"], world["tokens"][2]).json()
    second = _export(world, world["backend"], world["tokens"][2]).json()
    after = world["http"].get("/healthz").json()

    assert first == second
    assert (before["live_tokens"], before["recorded_hops"]) == (3, 2)
    assert (after["live_tokens"], after["recorded_hops"]) == (3, 2)


def test_a_record_that_goes_while_it_is_being_exported_is_not_a_crash(world, monkeypatch) -> None:
    """Another client's request can take the room between the two look-ups."""

    def gone(jti: str, **_: object) -> None:
        raise KeyError(jti)

    monkeypatch.setattr("sts.app.build_bundle", gone)
    response = _export(world, world["backend"], world["tokens"][2])

    assert (response.status_code, response.json()["error"]) == (400, "invalid_request")


def test_a_health_probe_does_not_discard_expired_records(proving_settings) -> None:
    """`/healthz` is unauthenticated. If it purged, anyone could erase evidence."""
    from datetime import UTC, datetime, timedelta

    from sts.tokens import IssuedToken

    store = TokenStore()
    long_ago = datetime.now(UTC) - timedelta(hours=2)
    store.record(
        IssuedToken(
            jti="expired-but-still-evidence",
            client_id="agent",
            subject="agent",
            audience=RESOURCE,
            scope=frozenset({"read"}),
            issued_at=long_ago,
            expires_at=long_ago + timedelta(minutes=5),
        )
    )
    registry = ClientRegistry.from_mapping(
        {"clients": {"agent": RegisteredClient(client_id="agent").registry_entry()}}
    )
    http = TestClient(create_app(settings=proving_settings, registry=registry, token_store=store))

    body = http.get("/healthz").json()

    assert body["live_tokens"] == 0
    assert store.get("expired-but-still-evidence") is not None


def test_a_chain_that_does_not_reach_its_root_is_not_exported(caplog) -> None:
    """The store does not let one happen. A bundle cut short would look tampered
    with, so if it ever did, the operator is told and the caller gets no bundle."""
    world = World()
    root = world.token("agent")
    hop = world.exchange("frontend", root, world.sign("agent", to="frontend", token=root))
    token = hop.json()["access_token"]
    assert world.evidence("frontend", token).status_code == 200

    del world.tokens._tokens[claims_of(root)["jti"]]  # noqa: SLF001
    caplog.set_level("INFO", logger="sts.audit")
    response = world.evidence("frontend", token)

    assert (response.status_code, response.json()["error"]) == (500, "server_error")
    assert "hops" not in response.json()
    assert "evidence_incomplete" in caplog.text
