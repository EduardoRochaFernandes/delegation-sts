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


def test_a_store_full_of_live_tokens_answers_503_and_spends_nothing(proving_settings) -> None:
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
    # A root, a hop, and a second root: the second hop does not fit.
    store = TokenStore(max_tokens=3)
    http = TestClient(
        create_app(settings=proving_settings, registry=registry, token_store=store),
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

    store._max = 4  # noqa: SLF001 - room appears, as it would once a token expired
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


# --- a second cold read ---------------------------------------------------------------


def _small_world(proving_settings, **stores):
    agent = RegisteredClient(client_id="agent")
    frontend = RegisteredClient(client_id="frontend")
    registry = ClientRegistry.from_mapping(
        {
            "clients": {
                "agent": agent.registry_entry(
                    allowed_scopes=["read", "write"], max_delegation_depth=0
                ),
                "frontend": frontend.registry_entry(
                    allowed_scopes=["read"], max_delegation_depth=4, serves_audiences=[RESOURCE]
                ),
            }
        }
    )
    http = TestClient(
        create_app(settings=proving_settings, registry=registry, **stores),
        raise_server_exceptions=False,
    )

    def root(scope: str | None = None) -> str:
        body = agent.form(proving_settings, grant_type="client_credentials")
        body["resource"] = RESOURCE
        if scope:
            body["scope"] = scope
        return http.post("/token", data=body).json()["access_token"]

    return {
        "http": http,
        "settings": proving_settings,
        "agent": agent,
        "frontend": frontend,
        "root": root,
    }


def test_a_503_from_a_full_token_quota_spends_nothing_and_records_nothing(
    proving_settings,
) -> None:
    """The server answered "retry shortly" and had already burned the delegator's
    single-use signature, and kept an evidence record for a hop that never
    happened. Both are put back."""
    tokens = TokenStore(max_tokens=100, max_tokens_per_client=1)
    world = _small_world(proving_settings, token_store=tokens)
    http, settings, agent, frontend = (world[k] for k in ("http", "settings", "agent", "frontend"))
    # frontend's quota of one is used up by a token of its own.
    own = frontend.form(settings, grant_type="client_credentials")
    own["resource"] = RESOURCE
    assert http.post("/token", data=own).status_code == 200

    subject = world["root"]()
    proof = agent.delegation_assertion(settings, to="frontend", subject="agent", scope="read")
    full = _exchange(world, frontend, subject, proof, SECOND_RESOURCE)

    assert (full.status_code, full.json()["error"]) == (503, "temporarily_unavailable")
    assert http.get("/healthz").json()["recorded_hops"] == 0, "evidence of a hop that never was"

    tokens._max_per_client = 2  # noqa: SLF001 - quota frees up, as it would on expiry
    retried = _exchange(world, frontend, subject, proof, SECOND_RESOURCE)
    assert retried.status_code == 200, "the 503 had spent the assertion it said to retry with"
    assert http.get("/healthz").json()["recorded_hops"] == 1


@pytest.mark.parametrize("typ", ["client-authentication+jwt", "JWT", "Client-Authentication+JWT"])
def test_the_explicit_client_authentication_type_is_accepted(typ, proving_settings) -> None:
    """RFC 10070 s4 says a client assertion SHOULD be typed this way. The server
    claimed to follow that RFC and refused its recommended header."""
    world = _small_world(proving_settings)
    body = world["agent"].form(world["settings"], grant_type="client_credentials")
    body["resource"] = RESOURCE
    body["client_assertion"] = world["agent"].assertion(world["settings"], header={"typ": typ})

    assert world["http"].post("/token", data=body).status_code == 200


@pytest.mark.parametrize("typ", ["at+jwt", "dlg+jwt", "authorization-grant+jwt", ""])
def test_any_other_type_is_still_refused_as_a_client_assertion(typ, proving_settings) -> None:
    world = _small_world(proving_settings)
    body = world["agent"].form(world["settings"], grant_type="client_credentials")
    body["resource"] = RESOURCE
    body["client_assertion"] = world["agent"].assertion(world["settings"], header={"typ": typ})

    response = world["http"].post("/token", data=body)

    assert (response.status_code, response.json()["error"]) == (400, "invalid_client")


def test_a_hop_assertion_is_not_accepted_before_its_not_before_time(proving_settings) -> None:
    """Client assertions honoured `nbf`; hop assertions ignored it."""
    world = _small_world(proving_settings)
    settings, agent, frontend = world["settings"], world["agent"], world["frontend"]
    now = int(datetime.now(UTC).timestamp())

    def attempt(nbf: int):
        proof = agent.delegation_assertion(
            settings, to="frontend", subject="agent", scope="read", claims={"nbf": nbf}
        )
        return _exchange(world, frontend, world["root"](), proof, SECOND_RESOURCE)

    assert attempt(now - 30).status_code == 200
    assert attempt(now + 30).status_code == 200, "inside the clock tolerance"
    early = attempt(now + 250)
    assert (early.status_code, early.json()["error"]) == (400, "invalid_request")


@pytest.mark.parametrize("granted", ["write", ""], ids=["a scope the token lacks", "no scope"])
def test_an_exchange_that_would_carry_no_scope_at_all_is_refused(granted, proving_settings) -> None:
    """It used to return 200 and a token with no `scope` claim: a chain extended
    while authorising nothing."""
    world = _small_world(proving_settings)
    proof = world["agent"].delegation_assertion(
        world["settings"], to="frontend", subject="agent", scope=granted
    )

    response = _exchange(world, world["frontend"], world["root"]("read"), proof, SECOND_RESOURCE)

    assert response.status_code == 400
    assert "access_token" not in response.json()


def _oauth_refusal(response) -> None:
    assert response.status_code == 400, (response.status_code, response.text[:200])
    assert response.json()["error"] == "invalid_request"
    assert set(response.json()) == {"error", "error_description"}
    assert response.headers["cache-control"] == "no-store"


def test_a_multipart_upload_is_refused_before_it_is_read(proving_settings) -> None:
    """An unauthenticated caller could have a file of any size spooled to disk,
    and was answered with a validation dump naming framework internals."""
    world = _small_world(proving_settings)

    response = world["http"].post(
        "/token",
        data={"grant_type": "client_credentials"},
        files={"client_assertion": ("a.bin", b"x" * 1024, "application/octet-stream")},
    )

    _oauth_refusal(response)
    assert "Temporary" not in response.text


@pytest.mark.parametrize("path", ["/token", "/introspect", "/revoke", "/evidence"])
def test_an_oversized_body_is_refused_on_every_endpoint(path, proving_settings) -> None:
    from sts.app import MAX_BODY_BYTES

    world = _small_world(proving_settings)

    response = world["http"].post(
        path,
        content=b"token=" + b"a" * (MAX_BODY_BYTES + 1),
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )

    _oauth_refusal(response)


def test_an_oversized_body_sent_without_a_length_is_refused_too(proving_settings) -> None:
    from sts.app import MAX_BODY_BYTES

    world = _small_world(proving_settings)

    def chunks():
        yield b"token="
        for _ in range(MAX_BODY_BYTES // 1024 + 8):
            yield b"a" * 1024

    response = world["http"].post(
        "/introspect",
        content=chunks(),
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )

    _oauth_refusal(response)


def test_a_body_of_another_content_type_is_refused(proving_settings) -> None:
    world = _small_world(proving_settings)

    response = world["http"].post("/token", json={"grant_type": "client_credentials"})

    _oauth_refusal(response)


@pytest.mark.parametrize("number", [101, 1500])
def test_too_many_parameters_are_refused_in_the_same_shape(proving_settings, number) -> None:
    """The framework's own limit answered with its own error format, and some
    of its versions have none."""
    world = _small_world(proving_settings)

    response = world["http"].post(
        "/token",
        content="&".join(f"p{i}=1" for i in range(number)),
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )

    _oauth_refusal(response)


def test_a_parameter_nobody_defined_is_ignored(proving_settings) -> None:
    """RFC 6749 s3.2: unrecognised parameters MUST be ignored. A hundred is the
    limit, not a hundred minus the ones the server knows."""
    world = _small_world(proving_settings)

    response = world["http"].post("/token", data={f"p{i}": "1" for i in range(100)})

    assert response.json()["error"] == "invalid_client", "authentication was reached"


# --- registry keys -----------------------------------------------------------------


def _jwk(key, **extra):
    return key.as_dict(private=False) | {"kid": key.thumbprint(), **extra}


def test_a_key_the_server_could_never_verify_with_is_refused() -> None:
    """A P-384 or Ed25519 key loaded, and the client then simply never worked."""
    from joserfc.jwk import ECKey, OKPKey

    for key in (ECKey.generate_key("P-384"), OKPKey.generate_key("Ed25519")):
        with pytest.raises(ClientRegistryError, match="only"):
            ClientRegistry.from_mapping({"clients": {"svc": _entry(jwks=[_jwk(key)])}})


def test_a_key_marked_for_encryption_is_refused() -> None:
    from joserfc.jwk import ECKey

    with pytest.raises(ClientRegistryError, match="signature key"):
        ClientRegistry.from_mapping(
            {"clients": {"svc": _entry(jwks=[_jwk(ECKey.generate_key("P-256"), use="enc")])}}
        )


def test_two_clients_cannot_be_registered_with_the_same_key() -> None:
    """Each could sign as the other, and a chain could not say who delegated."""
    shared = RegisteredClient(client_id="first")

    with pytest.raises(ClientRegistryError, match="same key"):
        ClientRegistry.from_mapping(
            {
                "clients": {
                    "first": shared.registry_entry(),
                    "second": shared.registry_entry(),
                }
            }
        )


# --- rotation cannot outrun the tokens it signed -------------------------------------


def test_rotating_faster_than_tokens_expire_is_refused() -> None:
    """With staging 2s and an interval of 3s the server ran, and a token's key
    left the JWKS with most of its life remaining."""
    with pytest.raises(ValueError, match="key_rotation_interval_seconds"):
        Settings(
            access_token_ttl_seconds=3600,
            key_retirement_grace_seconds=3700,
            key_staging_seconds=600,
            key_rotation_interval_seconds=700,
        )


def test_the_published_key_set_never_exceeds_its_cap_during_rotation() -> None:
    store = KeyStore()
    now = datetime.now(UTC)
    interval, staging = timedelta(minutes=30), timedelta(minutes=10)

    for step in range(40):
        now += timedelta(minutes=11)
        store.maintain(now, rotation_interval=interval, staging=staging)
        assert len(store.published(now)) <= 4, f"step {step}"


# --- importing the server does not start one -----------------------------------------


def test_importing_the_app_module_reads_no_configuration_and_builds_nothing() -> None:
    """`import sts.app` used to build the default app: it read the environment,
    generated keys and logged a start-up line, so a stray STS_ variable could
    break anything that imported it."""
    import os
    import subprocess
    import sys

    env = os.environ | {"STS_CLIENT_REGISTRY_PATH": "no-such-file.json"}
    done = subprocess.run(  # noqa: S603 - fixed argv, this interpreter
        [sys.executable, "-c", "import sts.app; print('imported')"],
        env=env,
        capture_output=True,
        text=True,
        errors="replace",
        check=False,
        timeout=60,
    )

    assert done.returncode == 0, done.stderr
    assert "STS ready" not in done.stderr
