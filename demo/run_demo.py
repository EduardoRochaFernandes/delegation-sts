"""The five-minute demo, as a script.

Builds a three-hop delegation chain in-process, exports an evidence bundle,
verifies it offline, then tampers with one stored assertion and verifies again.
The second run must fail and name the broken link.

    .venv/Scripts/python.exe -m demo.run_demo
"""

from __future__ import annotations

import base64
import json
import sys
import tempfile
from pathlib import Path

from fastapi.testclient import TestClient
from joserfc import jwt as jose
from joserfc.jwk import ECKey

from sts.app import create_app
from sts.clients import ClientRegistry
from sts.config import TOKEN_EXCHANGE_GRANT, Settings
from sts.delegation import AssertionStore
from sts.evidence import build_bundle, trusted_keys_from_registry
from sts.metadata import ACCESS_TOKEN_TYPE
from sts.replay import JtiCache
from sts.tokens import TokenStore
from verifier.verify_chain import verify_bundle

R1 = "https://api.local/inventory"
R2 = "https://api.local/orders"
R3 = "https://api.local/billing"
ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"  # noqa: S105


class Party:
    """A client with its own keypair, able to authenticate and to delegate."""

    def __init__(self, client_id: str) -> None:
        self.client_id = client_id
        self.key = ECKey.generate_key("P-256", auto_kid=True)

    @property
    def kid(self) -> str:
        return self.key.thumbprint()

    def public_jwk(self) -> dict:
        return self.key.as_dict(private=False) | {
            "kid": self.kid,
            "use": "sig",
            "alg": "ES256",
        }

    def auth(self, settings: Settings) -> dict[str, str]:
        import uuid
        from datetime import UTC, datetime, timedelta

        now = datetime.now(UTC)
        assertion = jose.encode(
            {"alg": "ES256", "kid": self.kid, "typ": "JWT"},
            {
                "iss": self.client_id,
                "sub": self.client_id,
                "aud": settings.token_endpoint,
                "jti": str(uuid.uuid4()),
                "iat": int(now.timestamp()),
                "exp": int((now + timedelta(seconds=60)).timestamp()),
            },
            self.key,
        )
        return {"client_assertion_type": ASSERTION_TYPE, "client_assertion": assertion}

    def delegate(
        self, settings: Settings, *, to: str, subject: str, scope: str, parent_hash: str | None
    ) -> str:
        import uuid
        from datetime import UTC, datetime, timedelta

        now = datetime.now(UTC)
        grant: dict = {"to": to, "scope": scope, "max_depth": 5}
        if parent_hash is not None:
            grant["parent_hash"] = parent_hash
        return jose.encode(
            {"alg": "ES256", "kid": self.kid, "typ": "dlg+jwt"},
            {
                "iss": self.client_id,
                "sub": subject,
                "aud": settings.token_endpoint,
                "jti": str(uuid.uuid4()),
                "iat": int(now.timestamp()),
                "exp": int((now + timedelta(seconds=120)).timestamp()),
                "dlg": grant,
            },
            self.key,
        )


def claims_of(token: str) -> dict:
    payload = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


def main() -> int:
    settings = Settings(issuer="http://localhost:8000", resource_audiences=(R1, R2, R3))
    agent, frontend, backend = Party("agent"), Party("frontend"), Party("backend")
    registry = ClientRegistry.from_mapping(
        {
            "clients": {
                "agent": {
                    "name": "Reconciliation agent",
                    "kind": "agent",
                    "allowed_scopes": ["inventory.read", "inventory.write"],
                    "max_delegation_depth": 0,
                    "jwks": [agent.public_jwk()],
                },
                "frontend": {
                    "name": "Inventory API",
                    "kind": "service",
                    "allowed_scopes": ["inventory.read", "inventory.write"],
                    "max_delegation_depth": 4,
                    "serves_audiences": [R1],
                    "jwks": [frontend.public_jwk()],
                },
                "backend": {
                    "name": "Orders service",
                    "kind": "service",
                    "allowed_scopes": ["inventory.read"],
                    "max_delegation_depth": 4,
                    "serves_audiences": [R2],
                    "jwks": [backend.public_jwk()],
                },
            }
        }
    )
    tokens, assertions = TokenStore(), AssertionStore()
    http = TestClient(
        create_app(
            settings=settings,
            registry=registry,
            jti_cache=JtiCache(),
            token_store=tokens,
            assertion_store=assertions,
        )
    )

    print("=" * 72)
    print("1. No shared secrets. Each party holds its own keypair.")
    for party in (agent, frontend, backend):
        print(f"     {party.client_id:9} kid {party.kid[:16]}...")

    print("\n2. The agent obtains a token for the inventory API.")
    body = agent.auth(settings) | {"grant_type": "client_credentials", "resource": R1}
    t1 = http.post("/token", data=body).json()["access_token"]
    c1 = claims_of(t1)
    print(f"     sub={c1['sub']}  act={c1.get('act')}  scope={c1.get('scope')}")

    print("\n3. Exchange WITHOUT a hop proof - must be refused.")
    body = frontend.auth(settings) | {
        "grant_type": TOKEN_EXCHANGE_GRANT,
        "subject_token": t1,
        "subject_token_type": ACCESS_TOKEN_TYPE,
        "resource": R2,
    }
    r = http.post("/token", data=body)
    print(f"     -> {r.status_code} {r.json().get('error')}")

    print("\n4. The agent signs a delegation to the inventory API, which presents it.")
    hop1 = agent.delegate(
        settings, to="frontend", subject="agent", scope="inventory.read", parent_hash=None
    )
    body = frontend.auth(settings) | {
        "grant_type": TOKEN_EXCHANGE_GRANT,
        "subject_token": t1,
        "subject_token_type": ACCESS_TOKEN_TYPE,
        "resource": R2,
        "delegation_assertion": hop1,
    }
    t2 = http.post("/token", data=body).json()["access_token"]
    c2 = claims_of(t2)
    print(f"     sub={c2['sub']}  act={c2['act']}  chain_hash={c2['chain_hash'][:20]}...")

    print("\n5. The inventory API delegates onward to the orders service.")
    hop2 = frontend.delegate(
        settings,
        to="backend",
        subject="agent",
        scope="inventory.read",
        parent_hash=c2["chain_hash"],
    )
    body = backend.auth(settings) | {
        "grant_type": TOKEN_EXCHANGE_GRANT,
        "subject_token": t2,
        "subject_token_type": ACCESS_TOKEN_TYPE,
        "resource": R3,
        "delegation_assertion": hop2,
    }
    t3 = http.post("/token", data=body).json()["access_token"]
    c3 = claims_of(t3)
    print(f"     sub={c3['sub']}  act={json.dumps(c3['act'])}")

    print("\n6. Export the evidence and verify it OFFLINE (PyJWT, keys supplied by")
    print("   the auditor, not by the bundle).")
    bundle = build_bundle(
        c3["jti"],
        store=tokens,
        assertion_store=assertions,
        registry=registry,
        settings=settings,
    )
    out = Path(tempfile.gettempdir()) / "delegation-evidence.json"
    out.write_text(json.dumps(bundle, indent=2), encoding="utf-8")
    # The auditor's own copy of the keys. Passing the bundle's own keys would be
    # circular -- that was review 0005's critical finding.
    trusted = trusted_keys_from_registry(registry)
    result = verify_bundle(bundle, trusted_keys=trusted, expected_issuer=settings.issuer)
    for hop in result.hops:
        if hop["role"] == "root":
            print(f"     [0] ok   {hop['client_id']} obtained a token for {hop['subject']}")
        else:
            print(f"         ok   {hop['delegator']} -> {hop['delegatee']}  scope={hop['scope']}")
    print(f"     => {'PASS' if result.ok else 'FAIL'}")
    print(f"     bundle written to {out}")

    print("\n7. Tamper with one stored assertion and verify again.")
    tampered = json.loads(json.dumps(bundle))
    victim = tampered["hops"][1]
    header, payload, signature = victim["assertion"].split(".")
    forged_claims = claims_of(victim["assertion"])
    forged_claims["dlg"]["scope"] = "inventory.read inventory.write"
    forged_payload = (
        base64.urlsafe_b64encode(json.dumps(forged_claims).encode()).rstrip(b"=").decode()
    )
    victim["assertion"] = f"{header}.{forged_payload}.{signature}"
    bad = verify_bundle(tampered, trusted_keys=trusted, expected_issuer=settings.issuer)
    print(f"     => {'PASS' if bad.ok else 'FAIL'}")
    for failure in bad.failures:
        print(f"     {failure}")

    print("\n8. A bundle forged from scratch, with the attacker's own key:")
    forger = Party("victim-agent")
    forged_hop = forger.delegate(
        settings, to="evil", subject="victim-agent", scope="admin delete", parent_hash=None
    )
    from verifier.verify_chain import _link_hash

    forged_bundle = {
        "version": 1,
        "issuer": settings.issuer,
        "subject_jti": "forged",
        "hops": [
            {
                "jti": "forged",
                "parent_jti": "forged-root",
                "client_id": "evil",
                "subject": "victim-agent",
                "audience": R3,
                "scope": ["admin", "delete"],
                "act": {"sub": "evil"},
                "chain_hash": _link_hash(None, forged_hop),
                "assertion": forged_hop,
                "issued_at": claims_of(t3)["iat"] and bundle["hops"][0]["issued_at"],
                "expires_at": bundle["hops"][0]["expires_at"],
                "revoked_at": None,
            },
            {
                "jti": "forged-root",
                "parent_jti": None,
                "client_id": "victim-agent",
                "subject": "victim-agent",
                "audience": R3,
                "scope": ["admin", "delete"],
                "act": None,
                "chain_hash": None,
                "assertion": None,
                "issued_at": bundle["hops"][0]["issued_at"],
                "expires_at": bundle["hops"][0]["expires_at"],
                "revoked_at": None,
            },
        ],
        "client_keys": {"victim-agent": {"keys": [forger.public_jwk()]}},
    }
    forged_result = verify_bundle(
        forged_bundle, trusted_keys=trusted, expected_issuer=settings.issuer
    )
    print(f"     => {'PASS' if forged_result.ok else 'FAIL'}")
    for failure in forged_result.failures:
        print(f"     {failure}")

    print("\n9. What this does NOT prove:")
    print("     Hash-linking makes tampering detectable, not impossible. Someone who")
    print("     can rewrite the store can rewrite every link after it too. What they")
    print("     cannot do is forge a delegator's signature -- and the keys above came")
    print("     from the auditor, not from the bundle.")
    print("=" * 72)

    return 0 if (result.ok and not bad.ok and not forged_result.ok) else 1


if __name__ == "__main__":
    sys.exit(main())
