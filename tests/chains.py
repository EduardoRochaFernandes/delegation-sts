"""A genuine chain of three parties (two hops), built once and reused.

Several test modules need the same starting point: a real server, three clients
with their own keys, a chain agent -> frontend -> backend, and the evidence
bundle for it. Property-based tests in particular cannot use function-scoped
fixtures, so this is a plain function.
"""

from __future__ import annotations

import base64
import json
from typing import Any

from fastapi.testclient import TestClient

from sts.app import create_app
from sts.clients import ClientRegistry
from sts.config import TOKEN_EXCHANGE_GRANT, Settings
from sts.delegation import AssertionStore
from sts.evidence import build_bundle, trusted_keys_from_registry
from sts.keystore import KeyStore
from sts.metadata import ACCESS_TOKEN_TYPE
from sts.tokens import TokenStore

from .conftest import RESOURCE, SECOND_RESOURCE, THIRD_RESOURCE, RegisteredClient


def claims_of(token: str) -> dict[str, Any]:
    payload = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


def build_chain(*, client_alg: str = "ES256", server_alg: str = "ES256") -> dict[str, Any]:
    """agent -> frontend -> backend, with hop proofs required."""
    settings = Settings(
        issuer="http://localhost:8000",
        signing_alg=server_alg,
        resource_audiences=(RESOURCE, SECOND_RESOURCE, THIRD_RESOURCE),
    )
    agent = RegisteredClient(client_id="agent", alg=client_alg)
    frontend = RegisteredClient(client_id="frontend", alg=client_alg)
    backend = RegisteredClient(client_id="backend", alg=client_alg)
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
    tokens, assertions = TokenStore(), AssertionStore()
    keystore = KeyStore(alg=server_alg)
    http = TestClient(
        create_app(
            settings=settings,
            keystore=keystore,
            registry=registry,
            token_store=tokens,
            assertion_store=assertions,
        )
    )

    def exchange(actor: RegisteredClient, subject_token: str, assertion: str, resource: str) -> str:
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
    response = http.post("/token", data=body)
    assert response.status_code == 200, response.text
    t1 = response.json()["access_token"]

    hop1 = agent.delegation_assertion(settings, to="frontend", subject="agent", scope="read")
    t2 = exchange(frontend, t1, hop1, SECOND_RESOURCE)
    hop2 = frontend.delegation_assertion(
        settings,
        to="backend",
        subject="agent",
        scope="read",
        parent_hash=claims_of(t2)["chain_hash"],
    )
    t3 = exchange(backend, t2, hop2, THIRD_RESOURCE)

    return {
        "http": http,
        "settings": settings,
        "registry": registry,
        "clients": {"agent": agent, "frontend": frontend, "backend": backend},
        "tokens": (t1, t2, t3),
        "hops": (hop1, hop2),
        "bundle": build_bundle(
            claims_of(t3)["jti"],
            store=tokens,
            assertion_store=assertions,
            registry=registry,
            settings=settings,
        ),
        # What an auditor would have obtained out of band.
        "keys": trusted_keys_from_registry(registry),
        # The service's published keys, as an auditor would have fetched them.
        "server_keys": http.get("/jwks.json").json(),
        # For tests that need to sign as the service, or to export another chain.
        "keystore": keystore,
        "token_store": tokens,
        "assertion_store": assertions,
    }
