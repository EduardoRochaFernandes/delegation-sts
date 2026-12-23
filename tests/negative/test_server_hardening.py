"""Defects found by a cold read of the repository, each pinned here.

A reader with no context cloned the project, followed the README, and tried to
break it. These are the server-side things that turned out to be wrong; the
verifier's are in ``tests/unit/test_verifier_audit.py`` and the story is in
``docs/reviews/0006-phase-5.md``.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from joserfc.jwk import RSAKey

from sts.app import configure_logging, create_app
from sts.clients import ClientRegistry, ClientRegistryError
from sts.config import TOKEN_EXCHANGE_GRANT, Settings
from sts.delegation import AssertionStore
from sts.keystore import KeyStatus, KeyStore
from sts.metadata import ACCESS_TOKEN_TYPE
from sts.tokens import IssuedToken, TokenStore

from ..chains import build_chain, claims_of  # noqa: TID252
from ..conftest import RESOURCE, SECOND_RESOURCE, THIRD_RESOURCE, RegisteredClient  # noqa: TID252

pytestmark = pytest.mark.negative


def _record(jti: str, client_id: str, issued: datetime, *, lifetime: int = 300) -> IssuedToken:
    return IssuedToken(
        jti=jti,
        client_id=client_id,
        subject=client_id,
        audience=RESOURCE,
        scope=frozenset({"read"}),
        issued_at=issued,
        expires_at=issued + timedelta(seconds=lifetime),
    )


# --- evidence cannot be erased by another client --------------------------------


def test_a_client_filling_its_own_quota_does_not_discard_anyone_elses_records() -> None:
    """Any authenticated client could erase every other client's expired records
    simply by requesting tokens until its own quota was full."""
    now = datetime.now(UTC)
    long_ago = now - timedelta(hours=2)
    store = TokenStore(max_tokens=100, max_tokens_per_client=2)
    store.record(_record("victims-evidence", "victim", long_ago - timedelta(hours=1)))
    store.record(_record("attacker-old", "attacker", long_ago))
    store.record(_record("attacker-live", "attacker", now))

    store.record(_record("attacker-new", "attacker", now))

    assert store.get("victims-evidence") is not None, "another client's evidence was purged"
    assert store.get("attacker-old") is None, "the client's own expired record should make room"
    assert store.get("attacker-new") is not None


def test_a_full_store_gives_up_only_its_oldest_expired_record() -> None:
    now = datetime.now(UTC)
    store = TokenStore(max_tokens=3, max_tokens_per_client=3)
    store.record(_record("oldest", "a", now - timedelta(hours=3)))
    store.record(_record("older", "b", now - timedelta(hours=2)))
    store.record(_record("live", "c", now))

    store.record(_record("new", "d", now))

    assert store.get("oldest") is None
    assert store.get("older") is not None, "more was discarded than was needed"
    assert store.get("live") is not None


# --- a refused exchange does not spend the delegator's signature ----------------


def _exchange(chain, actor, subject_token, proof, resource, **extra):
    body = actor.form(chain["settings"], grant_type=TOKEN_EXCHANGE_GRANT)
    body.update(
        {
            "subject_token": subject_token,
            "subject_token_type": ACCESS_TOKEN_TYPE,
            "resource": resource,
        }
    )
    if proof is not None:
        body["delegation_assertion"] = proof
    body.update(extra)
    return chain["http"].post("/token", data={k: v for k, v in body.items() if v is not None})


@pytest.mark.parametrize(
    ("broken", "error"),
    [
        ({"resource": "https://api.example.com/typo"}, "invalid_target"),
        ({"scope": "write"}, "invalid_scope"),
    ],
    ids=["a mistyped resource", "a scope beyond the grant"],
)
def test_a_request_refused_for_another_reason_leaves_the_assertion_usable(broken, error) -> None:
    chain = build_chain()
    child = chain["tokens"][1]
    frontend, backend = chain["clients"]["frontend"], chain["clients"]["backend"]
    proof = frontend.delegation_assertion(
        chain["settings"],
        to="backend",
        subject="agent",
        scope="read",
        parent_hash=claims_of(child)["chain_hash"],
    )

    refused = _exchange(chain, backend, child, proof, **{"resource": THIRD_RESOURCE, **broken})
    assert (refused.status_code, refused.json()["error"]) == (400, error)

    retried = _exchange(chain, backend, child, proof, THIRD_RESOURCE)
    assert retried.status_code == 200, "the first, refused request spent the assertion"

    replayed = _exchange(chain, backend, child, proof, THIRD_RESOURCE)
    assert replayed.status_code == 400, "single use must still hold once it has been accepted"


def test_a_store_full_of_live_evidence_answers_503_and_spends_nothing(proving_settings) -> None:
    """It used to escape as a bare, plain-text 500, after burning the assertion."""
    agent = RegisteredClient(client_id="agent")
    frontend = RegisteredClient(client_id="frontend")
    registry = ClientRegistry.from_mapping(
        {
            "clients": {
                "agent": agent.registry_entry(allowed_scopes=["read"], max_delegation_depth=0),
                "frontend": frontend.registry_entry(
                    allowed_scopes=["read"], max_delegation_depth=4, serves_audiences=[RESOURCE]
                ),
            }
        }
    )
    store = AssertionStore(max_entries=1)
    http = TestClient(
        create_app(settings=proving_settings, registry=registry, assertion_store=store),
        raise_server_exceptions=False,
    )
    world = {"http": http, "settings": proving_settings}

    def root() -> str:
        body = agent.form(proving_settings, grant_type="client_credentials")
        body["resource"] = RESOURCE
        return http.post("/token", data=body).json()["access_token"]

    def proof() -> str:
        return agent.delegation_assertion(
            proving_settings, to="frontend", subject="agent", scope="read"
        )

    assert _exchange(world, frontend, root(), proof(), SECOND_RESOURCE).status_code == 200

    second_root, second_proof = root(), proof()
    full = _exchange(world, frontend, second_root, second_proof, SECOND_RESOURCE)
    assert full.status_code == 503
    assert full.json()["error"] == "temporarily_unavailable"
    assert full.headers["retry-after"]

    store._max = 2  # noqa: SLF001 - room appears, as it would once evidence expired
    again = _exchange(world, frontend, second_root, second_proof, SECOND_RESOURCE)
    assert again.status_code == 200, "the refused request had already spent the assertion"


# --- what a caller with no right to a token can learn about it ------------------


def test_an_actor_token_does_not_reveal_whether_someone_elses_token_is_live() -> None:
    """The actor token used to be judged first, so an outsider got one answer for
    a live subject token and another for a revoked one."""
    chain = build_chain()
    root = chain["tokens"][0]
    agent, backend = chain["clients"]["agent"], chain["clients"]["backend"]

    def probe():
        return _exchange(
            chain,
            backend,  # does not serve the root token's audience
            root,
            None,
            THIRD_RESOURCE,
            actor_token="not.a.token",
            actor_token_type=ACCESS_TOKEN_TYPE,
        )

    while_live = probe()
    chain["http"].post("/revoke", data={**agent.form(chain["settings"]), "token": root})
    once_revoked = probe()

    assert while_live.status_code == once_revoked.status_code == 400
    assert while_live.json() == once_revoked.json()


def test_an_actor_token_type_without_an_actor_token_is_refused() -> None:
    """RFC 8693 s2.1: it "MUST NOT be included otherwise"."""
    chain = build_chain()
    child = chain["tokens"][1]
    frontend, backend = chain["clients"]["frontend"], chain["clients"]["backend"]
    proof = frontend.delegation_assertion(
        chain["settings"],
        to="backend",
        subject="agent",
        scope="read",
        parent_hash=claims_of(child)["chain_hash"],
    )

    response = _exchange(
        chain, backend, child, proof, THIRD_RESOURCE, actor_token_type=ACCESS_TOKEN_TYPE
    )

    assert (response.status_code, response.json()["error"]) == (400, "invalid_request")


# --- request hygiene ----------------------------------------------------------------


@pytest.mark.parametrize("repeated", ["resource", "subject_token", "scope", "client_assertion"])
def test_a_parameter_sent_twice_is_refused(repeated) -> None:
    """RFC 6749 s3.2. The last value used to win silently."""
    chain = build_chain()
    frontend = chain["clients"]["frontend"]
    body = frontend.form(chain["settings"], grant_type="client_credentials")
    body["resource"] = RESOURCE
    body["subject_token"] = "x"
    body["scope"] = "read"
    pairs = [*body.items(), (repeated, body[repeated])]

    response = chain["http"].post(
        "/token",
        content="&".join(f"{k}={v}" for k, v in pairs),
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )

    assert (response.status_code, response.json()["error"]) == (400, "invalid_request")
    assert repeated in response.json()["error_description"]


@pytest.mark.parametrize("path", ["/docs", "/redoc", "/openapi.json"])
def test_no_interactive_documentation_is_served(path) -> None:
    assert build_chain()["http"].get(path).status_code == 404


def test_the_metadata_lists_the_scopes_clients_can_actually_hold() -> None:
    """It used to advertise a hard-coded demo list, whatever was registered."""
    metadata = build_chain()["http"].get("/.well-known/oauth-authorization-server").json()

    assert metadata["scopes_supported"] == ["read", "write"]
    assert metadata["delegation_assertion_required"] is True
    assert metadata["delegation_assertion_typ"] == "dlg+jwt"


# --- the registry says what it means ----------------------------------------------


def _entry(**overrides):
    return RegisteredClient(client_id="svc").registry_entry(**overrides)


@pytest.mark.parametrize("depth", ["3", True, 2.9, None, [1]])
def test_a_delegation_depth_that_is_not_a_whole_number_is_refused(depth) -> None:
    """`int()` turned "3" into 3, True into 1 and 2.9 into 2 without a word."""
    with pytest.raises(ClientRegistryError, match="max_delegation_depth"):
        ClientRegistry.from_mapping({"clients": {"svc": _entry(max_delegation_depth=depth)}})


def test_a_misspelt_registry_field_is_refused() -> None:
    """Otherwise `may_introspects: true` is ignored and nobody finds out why."""
    with pytest.raises(ClientRegistryError, match="unknown field"):
        ClientRegistry.from_mapping({"clients": {"svc": _entry(serves_audience=[RESOURCE])}})


def test_a_weak_rsa_client_key_is_refused() -> None:
    """The JOSE library only warns about a 1024-bit key, and a warning is not a
    refusal. (The suite turns warnings into errors, so it is silenced here to
    show that the registry refuses on its own account.)"""
    import warnings

    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        weak = RSAKey.generate_key(1024, auto_kid=True)
        jwk = weak.as_dict(private=False) | {"kid": weak.thumbprint(), "alg": "RS256", "use": "sig"}

        with pytest.raises(ClientRegistryError, match="1024 bits"):
            ClientRegistry.from_mapping({"clients": {"svc": _entry(jwks=[jwk])}})


@pytest.mark.parametrize("client_id", ["dlg:agent", " agent", "agent ", ""])
def test_a_client_id_that_could_be_confused_is_refused(client_id) -> None:
    """`dlg:<id>` is where the server keeps delegation assertion ids."""
    with pytest.raises(ClientRegistryError):
        ClientRegistry.from_mapping({"clients": {client_id: _entry()}})


# --- the audit log exists -------------------------------------------------------------


def test_the_audit_log_is_written_once_logging_is_configured(capsys) -> None:
    """Under a bare `uvicorn sts.app:app` every audit line was dropped, because
    nothing gave the logger a handler."""
    sts_logger = logging.getLogger("sts")
    before = (list(sts_logger.handlers), sts_logger.propagate, sts_logger.level)
    sts_logger.handlers.clear()
    try:
        configure_logging("INFO")
        chain = build_chain()
        chain["http"].post("/token", data={"grant_type": "client_credentials"})
        written = capsys.readouterr().err
    finally:
        sts_logger.handlers[:] = before[0]
        sts_logger.propagate, sts_logger.level = before[1], before[2]

    assert "sts.audit" in written
    assert "request_refused" in written
    assert "reason=" in written


def test_configuring_logging_twice_does_not_double_the_output() -> None:
    sts_logger = logging.getLogger("sts")
    before = (list(sts_logger.handlers), sts_logger.propagate, sts_logger.level)
    sts_logger.handlers.clear()
    try:
        configure_logging("INFO")
        configure_logging("INFO")
        assert len(sts_logger.handlers) == 1
    finally:
        sts_logger.handlers[:] = before[0]
        sts_logger.propagate, sts_logger.level = before[1], before[2]


# --- key rotation can actually happen -------------------------------------------------


def test_rotation_publishes_a_successor_and_promotes_it_after_staging() -> None:
    store = KeyStore()
    first = store.active().kid
    start = datetime.now(UTC)
    hour, staging = timedelta(hours=1), timedelta(minutes=10)

    assert store.maintain(start, rotation_interval=hour, staging=staging) is None

    later = start + hour + timedelta(seconds=1)
    assert store.maintain(later, rotation_interval=hour, staging=staging) == "published"
    assert store.active().kid == first, "a freshly published key must not sign yet"
    assert len(store.published(later)) == 2

    assert store.maintain(later, rotation_interval=hour, staging=staging) is None

    after_staging = later + staging + timedelta(seconds=5)
    assert store.maintain(after_staging, rotation_interval=hour, staging=staging) == "promoted"
    assert store.active().kid != first
    assert store.get(first).status is KeyStatus.RETIRING, "the old key must stay verifiable"


def test_rotation_is_off_unless_an_interval_is_set() -> None:
    store = KeyStore()
    first = store.active().kid
    far_future = datetime.now(UTC) + timedelta(days=365)

    assert store.maintain(far_future, rotation_interval=None, staging=timedelta(0)) is None
    assert store.maintain(far_future, rotation_interval=timedelta(0), staging=timedelta(0)) is None
    assert store.active().kid == first


def test_a_rotation_interval_shorter_than_staging_is_refused() -> None:
    with pytest.raises(ValueError, match="key_rotation_interval_seconds"):
        Settings(key_rotation_interval_seconds=600, key_staging_seconds=600)


def test_tokens_keep_verifying_across_a_rotation_driven_by_requests() -> None:
    """End to end: the server rotates on its own, and an old token still
    introspects as active because its key is still remembered."""
    settings = Settings(
        issuer="http://localhost:8000",
        resource_audiences=(RESOURCE,),
        key_rotation_interval_seconds=601,
        key_staging_seconds=600,
    )
    rc = RegisteredClient(client_id="agent")
    registry = ClientRegistry.from_mapping(
        {"clients": {"agent": rc.registry_entry(allowed_scopes=["read"])}}
    )
    keystore = KeyStore()
    http = TestClient(create_app(settings=settings, keystore=keystore, registry=registry))
    token = http.post("/token", data=rc.form(settings)).json()["access_token"]
    first = keystore.active().kid

    # Two maintenance passes, as requests arriving later would cause.
    soon = datetime.now(UTC) + timedelta(seconds=602)
    keystore.maintain(
        soon, rotation_interval=timedelta(seconds=601), staging=timedelta(seconds=600)
    )
    keystore.maintain(
        soon + timedelta(seconds=601),
        rotation_interval=timedelta(seconds=601),
        staging=timedelta(seconds=600),
    )

    assert keystore.active().kid != first
    assert http.post("/introspect", data={**rc.form(settings), "token": token}).json()["active"]
    fresh = http.post("/token", data=rc.form(settings)).json()["access_token"]
    assert claims_of(fresh)["iss"] == settings.issuer
