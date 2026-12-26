"""Shared fixtures."""

from __future__ import annotations

import base64
import json
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from joserfc import jws, jwt
from joserfc.jwk import ECKey, RSAKey

from sts.app import create_app
from sts.clientauth import CLIENT_ASSERTION_TYPE
from sts.clients import Client, ClientKind, ClientRegistry
from sts.config import Settings
from sts.keystore import KeyStore
from sts.replay import JtiCache
from sts.tokens import TokenStore

#: A grace long enough to satisfy Settings' grace >= ttl + skew rule.
TEST_GRACE_SECONDS = 3600

#: Sentinel meaning "delete this claim" in an assertion override.
OMIT = object()

#: Assertions in tests are minted with a long (but still legal) lifetime. At 60
#: seconds the suite was wall-clock sensitive: under the load of a mutation run
#: an assertion minted at the start of a test could expire before it was used, so
#: a test would fail -- or pass -- for a reason that had nothing to do with what
#: it was testing. Mutation survivors moved between runs because of it. Anything
#: testing expiry overrides this explicitly.

#: Resource audiences the test server mints tokens for. Two, so exchange tests
#: can send a token from one service to another.
RESOURCE = "https://api.example.com/inventory"
SECOND_RESOURCE = "https://api.example.com/orders"
THIRD_RESOURCE = "https://api.example.com/billing"


def sign_by_hand(header: dict[str, Any], claims: dict[str, Any], key: ECKey | RSAKey) -> str:
    """A JWT with a genuine signature over a header the JOSE library would
    refuse to write: a ``crit``, a member it does not know."""
    signer = jws.JWSRegistry.algorithms["ES256" if isinstance(key, ECKey) else "RS256"]
    signed = b".".join(
        base64.urlsafe_b64encode(json.dumps(part).encode()).rstrip(b"=")
        for part in (header, claims)
    )
    signature = base64.urlsafe_b64encode(signer.sign(signed, key)).rstrip(b"=")
    return (signed + b"." + signature).decode()


def with_header(token: str, key: ECKey | RSAKey, **header: Any) -> str:
    """The same JWT, signed again with these header members added or replaced."""
    head, payload = (
        json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
        for part in token.split(".")[:2]
    )
    return sign_by_hand(head | header, payload, key)


class RegisteredClient:
    """A test client that holds a real keypair and can mint assertions.

    Negative tests need to produce assertions that are wrong in one specific way,
    so every header member and claim is overridable, and ``OMIT`` removes one.
    """

    def __init__(self, client_id: str = "agent-1", alg: str = "ES256") -> None:
        self.client_id = client_id
        self.alg = alg
        if alg == "ES256":
            self.private_key: ECKey | RSAKey = ECKey.generate_key("P-256", auto_kid=True)
        elif alg == "RS256":
            self.private_key = RSAKey.generate_key(2048, auto_kid=True)
        else:  # pragma: no cover - guards a typo in a test
            raise ValueError(f"unsupported test alg {alg!r}")
        #: The key this client makes DPoP proofs with (RFC 9449). Its own choice,
        #: and deliberately not the one it authenticates with.
        self.dpop_key: ECKey | RSAKey = (
            ECKey.generate_key("P-256") if alg == "ES256" else RSAKey.generate_key(2048)
        )

    @property
    def dpop_jkt(self) -> str:
        return self.dpop_key.thumbprint()

    def dpop_proof(
        self,
        settings: Settings,
        *,
        claims: dict[str, Any] | None = None,
        header: dict[str, Any] | None = None,
        key: ECKey | RSAKey | None = None,
        now: datetime | None = None,
    ) -> str:
        """A DPoP proof for ``POST`` to the token endpoint.

        Every header member and claim is overridable, and ``OMIT`` removes one,
        so a negative test can be wrong in exactly one way. ``key`` signs with a
        different key from the one in the header.
        """
        now = now or datetime.now(UTC)
        payload: dict[str, Any] = {
            "jti": str(uuid.uuid4()),
            "htm": "POST",
            "htu": settings.token_endpoint,
            "iat": int(now.timestamp()),
        }
        payload.update(claims or {})
        payload = {k: v for k, v in payload.items() if v is not OMIT}
        head: dict[str, Any] = {
            "typ": "dpop+jwt",
            "alg": self.alg,
            "jwk": self.dpop_key.as_dict(private=False),
        }
        head.update(header or {})
        head = {k: v for k, v in head.items() if v is not OMIT}
        return jwt.encode(head, payload, key or self.dpop_key)

    @property
    def kid(self) -> str:
        return self.private_key.thumbprint()

    @property
    def public_jwk(self) -> dict[str, Any]:
        jwk = self.private_key.as_dict(private=False)
        jwk["kid"] = self.kid
        jwk["use"] = "sig"
        jwk["alg"] = self.alg
        return jwk

    def registry_entry(self, **overrides: Any) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "name": f"Test {self.client_id}",
            "kind": ClientKind.SERVICE.value,
            "allowed_scopes": ["inventory.read"],
            "max_delegation_depth": 1,
            "active": True,
            "jwks": [self.public_jwk],
        }
        entry.update(overrides)
        return entry

    def to_client(self, **overrides: Any) -> Client:
        return ClientRegistry.from_mapping(
            {"clients": {self.client_id: self.registry_entry(**overrides)}}
        ).get(self.client_id)  # type: ignore[return-value]

    def assertion(
        self,
        settings: Settings,
        *,
        claims: dict[str, Any] | None = None,
        header: dict[str, Any] | None = None,
        key: ECKey | RSAKey | None = None,
        now: datetime | None = None,
        lifetime_seconds: int = 240,
    ) -> str:
        now = now or datetime.now(UTC)
        payload: dict[str, Any] = {
            "iss": self.client_id,
            "sub": self.client_id,
            "aud": settings.issuer,
            "jti": str(uuid.uuid4()),
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(seconds=lifetime_seconds)).timestamp()),
        }
        payload.update(claims or {})
        payload = {k: v for k, v in payload.items() if v is not OMIT}

        head: dict[str, Any] = {"alg": self.alg, "kid": self.kid, "typ": "JWT"}
        head.update(header or {})
        head = {k: v for k, v in head.items() if v is not OMIT}

        return jwt.encode(head, payload, key or self.private_key)

    def delegation_assertion(
        self,
        settings: Settings,
        *,
        to: str,
        subject: str,
        scope: str,
        parent_hash: str | None = None,
        max_depth: int = 5,
        claims: dict[str, Any] | None = None,
        header: dict[str, Any] | None = None,
        key: ECKey | RSAKey | None = None,
        now: datetime | None = None,
        lifetime_seconds: int = 240,
        token_jti: Any = None,
        resource: Any = None,
    ) -> str:
        """Sign a hop assertion as this client (the delegator).

        Every field is overridable so a negative test can be wrong in exactly one
        way.
        """
        now = now or datetime.now(UTC)
        grant: dict[str, Any] = {"to": to, "scope": scope, "max_depth": max_depth}
        if parent_hash is not None:
            grant["parent_hash"] = parent_hash
        if token_jti is not None:
            grant["token_jti"] = token_jti
        if resource is not None:
            grant["resource"] = resource
        payload: dict[str, Any] = {
            "iss": self.client_id,
            "sub": subject,
            "aud": settings.issuer,
            "jti": str(uuid.uuid4()),
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(seconds=lifetime_seconds)).timestamp()),
            "dlg": grant,
        }
        payload.update(claims or {})
        payload = {k: v for k, v in payload.items() if v is not OMIT}

        head: dict[str, Any] = {"alg": self.alg, "kid": self.kid, "typ": "dlg+jwt"}
        head.update(header or {})
        head = {k: v for k, v in head.items() if v is not OMIT}
        return jwt.encode(head, payload, key or self.private_key)

    def form(self, settings: Settings, **kwargs: Any) -> dict[str, str]:
        """A complete token-endpoint form body for this client."""
        return {
            "grant_type": kwargs.pop("grant_type", "client_credentials"),
            "client_assertion_type": kwargs.pop("client_assertion_type", CLIENT_ASSERTION_TYPE),
            "client_assertion": kwargs.pop("client_assertion", None)
            or self.assertion(settings, **kwargs),
        }


@pytest.fixture
def settings() -> Settings:
    return Settings(
        issuer="http://localhost:8000",
        signing_alg="ES256",
        resource_audiences=(RESOURCE,),
    )


@pytest.fixture
def multi_resource_settings() -> Settings:
    """Three audiences, so a chain can move a token between services.

    Kept separate from `settings`: with more than one audience configured the
    `resource` parameter becomes required (ADR 0004), which is correct but would
    otherwise silently change every pre-existing issuance test.
    """
    # Phase-3-era behaviour: the chain mechanics without the hop proof. Kept so
    # those tests keep testing what they were written for; Phase 4 has its own
    # fixture with the secure default left on.
    return Settings(
        issuer="http://localhost:8000",
        signing_alg="ES256",
        resource_audiences=(RESOURCE, SECOND_RESOURCE, THIRD_RESOURCE),
        require_delegation_assertions=False,
    )


@pytest.fixture
def proving_settings() -> Settings:
    """Three audiences and hop proofs required -- the server's real default."""
    return Settings(
        issuer="http://localhost:8000",
        signing_alg="ES256",
        resource_audiences=(RESOURCE, SECOND_RESOURCE, THIRD_RESOURCE),
    )


@pytest.fixture
def keystore(settings: Settings) -> KeyStore:
    return KeyStore(
        alg=settings.signing_alg,
        retirement_grace_seconds=settings.key_retirement_grace_seconds,
    )


@pytest.fixture
def registered_client() -> RegisteredClient:
    return RegisteredClient()


@pytest.fixture
def registry(registered_client: RegisteredClient) -> ClientRegistry:
    return ClientRegistry.from_mapping(
        {"clients": {registered_client.client_id: registered_client.registry_entry()}}
    )


@pytest.fixture
def jti_cache() -> JtiCache:
    return JtiCache()


@pytest.fixture
def token_store() -> TokenStore:
    return TokenStore()


@pytest.fixture
def client(
    settings: Settings,
    keystore: KeyStore,
    registry: ClientRegistry,
    jti_cache: JtiCache,
    token_store: TokenStore,
) -> TestClient:
    return TestClient(
        create_app(
            settings=settings,
            keystore=keystore,
            registry=registry,
            jti_cache=jti_cache,
            token_store=token_store,
        )
    )


def obtain_token(
    http: TestClient, rc: RegisteredClient, settings: Settings, **kwargs
) -> dict[str, object]:
    """Run a full client_credentials request and return the parsed response."""
    body = rc.form(settings, grant_type="client_credentials")
    for key in ("scope", "resource"):
        if key in kwargs:
            body[key] = kwargs.pop(key)
    response = http.post("/token", data=body, **kwargs)
    return {"status": response.status_code, "body": response.json(), "headers": response.headers}


@pytest.fixture(params=["ES256", "RS256"])
def any_alg(request: pytest.FixtureRequest) -> str:
    """Run a test against every signing algorithm the STS claims to support."""
    return request.param
